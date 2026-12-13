"""Audit both recorded studies using the standard library. MIT. Francisco Angulo de Lafuente."""

import hashlib
import itertools
import json
from pathlib import Path
import statistics
import sys
import argparse
import subprocess

R = Path(__file__).resolve().parent
sys.path.insert(0, str(R / "tests"))
from measure import summary, arms, pairs


def need(x, reason):
    if not x:
        raise ValueError(reason)


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def manifest(name):
    lines = (R / name).read_text(encoding="utf-8-sig").splitlines()
    seen = set()
    for line in lines:
        h, f = line.split("  ", 1)
        p = (R / f).resolve()
        need(p.is_relative_to(R) and p not in seen and digest(p) == h, f)
        seen.add(p)
    if name == "BASELINE.sha256":
        need(len(seen) == 53, "Control inventory")
    print("PASS", name, len(seen), "unsigned checksums")


def blob(n):
    h = hashlib.sha384()
    unit = bytes(range(256)) * 4096
    for i in range(n):
        h.update(i.to_bytes(4, "big"))
        h.update(unit[4:])
    return h.hexdigest()


def same(a, b):
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(v, b[k]) for k, v in a.items())
    if isinstance(a, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return abs(a - b) < 1e-7


def inspect(r):
    def load(f):
        return json.loads((r / (f + ".json")).read_bytes())

    totals = {
        "performance": (529453, 528877, 958816, 98147),
        "selected": (456307, 456307, 768751, 94181),
    }
    plan = digest(R / "PLAN.md")
    if (r / "measure.json").exists():
        m = load("measure")
        rows = m["blocks"]
        need(
            m["plan"] == plan and len(rows) == 12 and len(m["warmup"]) == 2, "precommit"
        )
        unique = set()
        for i, row in enumerate(rows):
            need(list(row) == list(arms[:: 1 if i % 2 == 0 else -1]), "order")
            for arm, x in row.items():
                selected = arm == "selected"
                need(
                    x["arm"] == arm
                    and x["pair"] == pairs[i % 3]
                    and x["n"] == (1, 1063, 4092)[(i + i // 3) % 3],
                    "trial identity",
                )
                need(
                    x["domain"] not in unique and len(x["domain"]) == 64,
                    "reused domain",
                )
                unique.add(x["domain"])
                need(
                    x["consent_count"] == 4
                    and x["full_ms"] >= x["elapsed_ms"] >= x["handshake_ms"] > 0,
                    "timing scope",
                )
                need(
                    hashlib.sha256(
                        bytes((17 * j + 5) % 256 for j in range(x["n"]))
                    ).hexdigest()
                    == x["digest"],
                    "page data",
                )
                fs, items = x["frames"], x["attachments"]
                need(
                    (
                        len(fs),
                        sum(flag for n, flag in fs),
                        len(items),
                        sum(c for k, v, c in items),
                    )
                    == ((36, 36, 7, 15) if selected else (49, 47, 8, 19)),
                    "fan-out",
                )
                total = sum(n for n, flag in fs)
                sent = sum(n for n, flag in fs if flag)
                one = sum(v for k, v, c in items)
                copies = sum(v * c for k, v, c in items)
                need(
                    (total + one, sent + one, sent + copies, x["control"])
                    == totals[arm],
                    "frame totals",
                )
                need(
                    tuple(x[k] for k in ("generated", "routed", "unicast", "control"))
                    == totals[arm],
                    "frame accounting",
                )
        need(same(summary(rows), m["summary"]), "resampling")
        need(len(m["files"]) == 18, "file counts")
        for size in (1, 10, 100):
            target = blob(size)
            for arm in arms:
                group = [
                    v
                    for v in m["files"]
                    if v["file_bytes"] == size * 2**20 and v["arm"] == arm
                ]
                need(
                    len(group) == 3 and {v["pair"] for v in group} == set(pairs),
                    "schedule",
                )
                wire = 44 + 4108 * ((size * 2**20 + 4091) // 4092)
                for v in group:
                    need(
                        v["approvals"] == 4
                        and v["seconds"] > 0
                        and v["sha384"] == target,
                        "file delivery",
                    )
                    need(
                        v["ciphertext"] == wire
                        and (v["shared"] - wire, v["unicast"] - wire, v["control"])
                        == totals[arm][1:],
                        "file accounting",
                    )
        print(
            "PASS timed trials",
            [round(m["summary"][a]["elapsed_ms"]["median"], 3) for a in arms],
        )
    if (r / "strict.json").exists():
        item = load("strict")
        need(
            item["size"] == 1048576
            and item["pages"] == 257
            and item["sha384"] == blob(1)
            and item["plan"] == plan,
            "strict transfer",
        )
        need(
            [
                item[k]
                for k in ("generated", "routed", "unicast", "enrollment", "permit")
            ]
            == [257 * n for n in (529453, 528877, 958816, 59060, 39087)],
            "strict totals",
        )
        need(item["full_seconds"] >= item["seconds"] > 0, "strict time")
        print("PASS 257 strict releases", round(item["full_seconds"], 3), "seconds")
    for profile in ("availability2", "availability22"):
        a = load(profile)
        need(
            len(a) == 15
            and {(v["pair"], v["case"]) for v in a}
            == set(
                itertools.product(
                    pairs,
                    (
                        "live",
                        "absent_initial",
                        "absent_late",
                        "selected_lost",
                        "only_one",
                    ),
                )
            ),
            "availability matrix",
        )
        for v in a:
            wanted = v["case"] in ("live", "absent_late") or (
                v["case"] == "absent_initial" and profile == "availability22"
            )
            need(v["delivered"] is wanted, "outage result")
            if profile == "availability22" and v["case"] == "absent_initial":
                need(v["journals"] == v["pair"] + "AB", "offline role contacted")
    d = load("dispatch")
    need(
        d["lost_ack"] == "fenced" and d["start_winners"] == d["commit_winners"] == 1,
        "lost ack or writer race",
    )
    need(len(d["replacements"]) == 9 and len(set(d["controls"])) >= 18, "replacements")
    for p, s in itertools.product(pairs, ("prepared", "voted", "first_grant")):
        x, y = d["replacements"][p + "-" + s]
        need(x == p and y in pairs and x != y and x[0] not in y, "fresh selection")
    c = load("controls")
    loss = c["loss"]
    need(
        len(c["coalitions"]) == 16
        and sum(row["determines_G"] for row in c["coalitions"].values()) == 1,
        "coalition",
    )
    need(
        len(loss) == 16
        and {v["loss"] for v in loss}
        == {
            "".join(t) or "none"
            for n in range(5)
            for t in itertools.combinations("LHXS", n)
        },
        "family coverage",
    )
    for v in loss:
        keys = set(v["loss"])
        need(
            v["object"] == v["record"] == (set("LHX") <= keys)
            and v["dual_signature"] == (set("LS") <= keys),
            "family control",
        )
    need(len(c["denied"]) == 49 and all(c["denied"].values()), "lifecycle")
    need(
        c["stream"]["pages"] == 3 and c["stream"]["size"] == 9201,
        "strict selected stream",
    )
    i = load("interop")
    need(
        len(i["positive"]) == 21
        and {(v["js_roles"], v["payload"]) for v in i["positive"]}
        == set(
            itertools.product(("", "A", "B", "12", "A1", "B2", "AB12"), (1, 1063, 4092))
        ),
        "mixed roles",
    )
    for v in i["positive"]:
        need(
            v["sha256"]
            == hashlib.sha256(
                bytes((17 * j + 5) % 256 for j in range(v["payload"]))
            ).hexdigest()
            and v["bytes"] == 456307,
            "mixed delivery",
        )
    neg = i["negative"]
    modes = [{v["case"] for v in neg if v["js"] == flag} for flag in (True, False)]
    need(
        len(neg) == 210
        and len(modes[0]) == 105
        and modes[0] == modes[1]
        and all(x["expected"] == x["observed"] for x in neg),
        "mixed rejects",
    )
    late = load("late")
    for profile in arms:
        tests = late[profile]["trials"]
        need(
            len(tests) == 9
            and {(v["pair"], v["slot"]) for v in tests}
            == set(itertools.product(pairs, (None, 0, 1))),
            "both witness slots",
        )
        for v in tests:
            need(
                v["callbacks"] == 1 and v["delivered"] == (v["slot"] is None),
                "consent or availability",
            )
            if v["slot"] is None:
                need(
                    set(v["signing_roles"])
                    == set("AB" + (v["pair"] if profile == "performance" else "12")),
                    "four signing roles",
                )
            else:
                need(v["offline"] == v["pair"][v["slot"]], "member lost")
    need(
        late["selected"]["after_decrypt"]
        == dict(verified_openings=1, state="fenced", replays_denied=3, callbacks=1),
        "post-decryption replay fence",
    )
    if r.name == "clean":
        need(
            {"mismatched journal", "unenrolled witness"} <= set(d["controls"]),
            "physical role",
        )
    files = load("files")
    need(
        len(set(files["rejections"])) == 25
        and files["pages"] == [1, 4091, 4092, 4093, 8184, 8185, 100000],
        "file cases",
    )
    need(
        files["roundtrips"] == 4
        and files["atomic_publishers"] == 1
        and files["strict_consent"] == [0, 1]
        and files["source_change"] == "refused"
        and files["resume_corruption"] == "refused",
        "file release",
    )
    model = load("proof")
    need(model["model_sha256"] == digest(R / "formal/release.pv"), "formal source")
    need(
        len(model["baseline"]) == 6
        and all(
            q.endswith("is true." if i != 5 else "is false.")
            for i, q in enumerate(model["baseline"])
        ),
        "symbolic",
    )
    need(
        len(model["controls"]) == 5
        and all(v.endswith("is false.") for v in model["controls"].values()),
        "mutations",
    )
    print(
        "PASS",
        r.name,
        "availability, reauthorization, interop, file, disclosure and symbolic checks",
    )


def supplemental(r, stored=False):
    def get(label):
        return json.loads((r / (label + ".json")).read_bytes())

    for name in ("availability2", "availability22"):
        lab = get(name)
        old = name == "availability2"
        cases = ("live", "absent_initial", "absent_late", "selected_lost", "only_one")
        need(
            len(lab) == 15
            and {(v["pair"], v["case"]) for v in lab}
            == set(itertools.product(pairs, cases)),
            "supplemental cases",
        )
        for t in lab:
            p = t["pair"]
            omitted = sorted(set("123") - set(p))
            c = t["case"]
            start = p if c == "absent_initial" else p[:1] if c == "only_one" else "123"
            prep = c != "only_one" and (c != "absent_initial" or not old)
            need(
                t["initial_journals"] == ("123" if old else start) + "AB",
                "initial membership",
            )
            need(
                t["enrolled"]
                == ("123AB" if old else "" if c == "only_one" else p + "AB")
                and t["prepared"] == prep,
                "enrolled identities",
            )
            need(
                t["stopped_before"] == (sorted(set("123") - set(start)) if old else []),
                "early abort",
            )
            need(
                t["stopped_after"]
                == (
                    [p[0]]
                    if c == "selected_lost"
                    else omitted if old and c == "absent_late" else []
                ),
                "late abort",
            )
            need(
                t["detached"] == (omitted if not old and c == "absent_late" else []),
                "unused journal",
            )
            need(
                t["journals"] == (p + "AB" if t["detached"] else t["initial_journals"]),
                "final membership",
            )
            need(t["delivered"] == (prep and c != "selected_lost"), "observed outcomes")
    for engine in ("performance", "selected"):
        data = get("sole_" + engine)
        stage = "preparation" if engine == "performance" else "enrollment"
        need(
            data["engine"] == engine
            and data["rows"]
            == [
                dict(pair=p, live=live, denied_at=stage, callbacks=0)
                for live in "123"
                for p in pairs
            ],
            "sole witness coverage",
        )
        if engine == "selected":
            nonce = bytes(range(32))
            need(
                data["vector"]
                == dict(
                    nonce=nonce.hex(),
                    intent=hashlib.sha256(b"QG22/stream" + nonce).hexdigest(),
                ),
                "strict intent",
            )
    a = get("restart")
    need(len(a) == 3 and [v["aborted"] for v in a] == list(pairs), "restart rows")
    for v in a:
        candidates = [p for p in pairs if p != v["aborted"]]
        need(
            v["draws"] == [candidates]
            and v["approved"] == candidates[:1]
            and v["delivered"]
            and v["state"] == "finished",
            "restart selection",
        )
    need(
        get("views")
        == dict(
            events=[
                "A enter",
                "derive object key using G",
                "A exit",
                "synthetic consent",
                "B enter",
                "derive object key using G",
                "B exit",
            ],
            payload_verified=True,
        ),
        "endpoint order",
    )
    need(get("files")["source_change_callbacks"] == [0], "mutation reached consent")
    need(
        get("late")["selected"]["after_decrypt"]
        == dict(verified_openings=1, state="fenced", replays_denied=3, callbacks=1),
        "rechecked fence",
    )
    need(
        len(get("dispatch")["replacements"]) == 9
        and {"mismatched journal", "unenrolled witness"}
        <= set(get("dispatch")["controls"]),
        "rechecked dispatch",
    )
    if stored:
        before = get("before")
        need(
            [v["aborted"] for v in before] == list(pairs)
            and all(
                v["draws"] == [list(pairs)]
                and not v["delivered"]
                and v["approved"] == []
                and v["state"] == "aborted"
                for v in before
            ),
            "original scheduler regression",
        )
    if stored or (r / "strict_selected.json").exists():
        extra = get("strict_selected")
        need(
            extra["sha384"] == blob(1)
            and extra["pages"] == extra["simulated_consents"] == 257
            and extra["size"] == 1048576
            and extra["pair"] == "13"
            and extra["full_seconds"] >= extra["seconds"] > 0,
            "strict QG22 coverage",
        )
        need(
            extra["driver_sha256"] == digest(R / "tests/strict_selected.py"),
            "strict QG22 source",
        )
        need(
            [
                extra[k]
                for k in ("generated", "routed", "unicast", "enrollment", "permit")
            ]
            == [257 * n for n in (456307, 456307, 768751, 55094, 39087)],
            "strict QG22 totals",
        )
        print(
            "PASS 257 strict QG22 releases", round(extra["full_seconds"], 3), "seconds"
        )
    print(
        "PASS",
        r.name,
        "enrollment, disconnect timing, cross-call scheduling, endpoint and source controls",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--fresh", type=Path)
    args = parser.parse_args()
    manifest("BASELINE.sha256")
    manifest("SHA256SUMS.txt")
    subprocess.run([sys.executable, "-B", R / "performance/verify.py"], check=True)
    for name in ("initial", "clean"):
        r = R / "evidence" / name
        need(
            all((r / (n + ".json")).is_file() for n in ("measure", "strict")),
            "missing timing data",
        )
        inspect(r)
    supplemental(R / "evidence" / "postreview", True)
    if args.fresh:
        inspect(args.fresh)
        supplemental(args.fresh)
