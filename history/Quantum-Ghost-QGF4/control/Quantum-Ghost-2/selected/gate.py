"""QGF2.2 trusted local coordinator and durable, single-use intent ledger.
Do not expose the synthetic host adapter to network clients. MIT.
Francisco Angulo de Lafuente
"""

from dataclasses import dataclass
from contextlib import ExitStack
from pathlib import Path
from secrets import choice
import sqlite3
from threading import Lock
from enrolled import Operation
from parties import H, exact, need, rand, Rejected
from policy import u64

PAIRS = ("12", "13", "23")


@dataclass(frozen=True)
class Request:
    token: bytes
    audience: bytes
    content: bytes
    pairs: tuple

    def __post_init__(self):
        for v in (self.token, self.audience, self.content):
            exact(v, 32)
        need(
            type(self.pairs) is tuple
            and len(self.pairs) > 0
            and tuple(p for p in PAIRS if p in self.pairs) == self.pairs
        )

    @property
    def digest(self):
        return H(
            b"QG22/request",
            self.token,
            self.audience,
            self.content,
            "".join(self.pairs).encode(),
        )


class Ledger:
    """One trusted authority. Crash-ambiguous reservations remain blocked.
    A protected non-rollback volume is required. Readers see no plaintext or key.
    """

    def __init__(self, path, anchor, *, create=False):
        self.anchor = exact(anchor, 32)
        path = Path(path).resolve()
        if create:
            path.touch(exist_ok=False)
        self.db = sqlite3.connect(
            path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5
        )
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            if create:
                self.db.execute(
                    "CREATE TABLE authority (id INTEGER PRIMARY KEY CHECK(id=1), anchor BLOB NOT NULL)"
                )
                self.db.execute("INSERT INTO authority VALUES (1,?)", (anchor,))
                self.db.execute(
                    "CREATE TABLE requests(token BLOB PRIMARY KEY, digest BLOB NOT NULL, seq INTEGER NOT NULL, status TEXT NOT NULL, lease BLOB NOT NULL, seats TEXT NOT NULL)"
                )
            need(
                self.db.execute("SELECT id,anchor FROM authority").fetchall()
                == [(1, self.anchor)]
            )
        except Exception:
            self.close()
            raise

    def close(self):
        self.db.close()

    def status(self, request):
        row = self.db.execute(
            "SELECT status FROM requests WHERE token=? AND digest=?",
            (request.token, request.digest),
        ).fetchone()
        return row[0] if row else None

    def excluded(self, request):
        """Filter the last aborted pairing before drawing. start() rechecks atomically."""
        row = self.db.execute(
            "SELECT digest,status,seats FROM requests WHERE token=?", (request.token,)
        ).fetchone()
        if row is None:
            return set()
        need(
            row[0] == request.digest and row[1] == "aborted" and row[2] in request.pairs
        )
        return {row[2]}

    def start(self, request, seats):
        need(type(request) is Request and seats in request.pairs)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                "SELECT digest,seq,status,seats FROM requests WHERE token=?",
                (request.token,),
            ).fetchone()
            need(
                row is None
                or (
                    row[0] == request.digest and row[2] == "aborted" and row[3] != seats
                )
            )
            seq = 1 if row is None else row[1] + 1
            lease = H(
                b"QG22/attempt",
                self.anchor,
                request.digest,
                u64(seq),
                seats.encode(),
                rand(32),
            )
            if row:
                cur = self.db.execute(
                    "UPDATE requests SET seq=?,status='preparing',lease=?,seats=? WHERE token=? AND status='aborted' AND digest=?",
                    (seq, lease, seats, request.token, request.digest),
                )
            else:
                cur = self.db.execute(
                    "INSERT INTO requests VALUES(?,?,?,'preparing',?,?)",
                    (request.token, request.digest, seq, lease, seats),
                )
            need(cur.rowcount == 1)
            self.db.commit()
            return lease
        except BaseException:
            self.db.rollback()
            raise

    def advance(self, request, lease, new):
        need(new in ("aborted", "refused", "fenced", "finished"))
        previous = "fenced" if new == "finished" else "preparing"
        cur = self.db.execute(
            "UPDATE requests SET status=? WHERE token=? AND digest=? AND lease=? AND status=?",
            (new, request.token, request.digest, exact(lease, 32), previous),
        )
        need(cur.rowcount == 1)


class Unavailable(Exception):
    """Raised only by the local trusted availability monitor."""


class Coordinator:
    """Serialize a single host. Replacements never reuse old messages.
    No retry on denial, malformed traffic, stale authorization or ambiguous release.
    """

    def __init__(self, lab, ledger):
        need(
            ledger.anchor
            == H(b"QG22/authority", lab.issuer.public, lab.operator.public)
        )
        self.lab = lab
        self.ledger = ledger
        self.lock = Lock()

    def deliver(self, request, data, consent, available, *, observe=None):
        need(self.lock.acquire(False))
        try:
            return self._deliver(request, data, consent, available, observe)
        finally:
            self.lock.release()

    def _deliver(self, req, data, consent, available, observe):
        need(
            type(req) is Request
            and type(data) is bytes
            and 0 < len(data) <= 4092
            and H(data) == req.content
        )
        need(callable(consent) and callable(available))
        attempted = self.ledger.excluded(req)

        def online():
            a = frozenset(available())
            need(a <= self.lab.available)
            return a

        while True:
            active = online()
            candidates = [
                p
                for p in req.pairs
                if p in self.lab.allowed and p not in attempted and set(p) <= active
            ]
            need(bool(candidates))
            seats = choice(candidates)
            attempted.add(seats)
            lease = self.ledger.start(req, seats)
            sealed = False
            try:
                with ExitStack() as stack:
                    op = Operation(self.lab, stack, seats=seats, intent=lease)

                    def check(stage):
                        if observe:
                            observe(stage, seats, lease, op.e.domain)
                        if not set(seats) <= online():
                            raise Unavailable()

                    def decide(d, z, n):
                        return (
                            consent(req.digest, seats, lease, op.e.domain, d, z, n)
                            is True
                        )

                    op.prepare(data=data, consent=decide)
                    check("prepared")
                    a = op.sender()
                    b = op.receiver(a)
                    check("voted")
                    grants = {}
                    for slot in "12":
                        if slot == "2":
                            check("first_grant")
                            # A lost response from the last required witness is ambiguous.
                            self.ledger.advance(req, lease, "fenced")
                            sealed = True
                        grants[slot] = op.roles[slot].witness(
                            a[slot],
                            b[slot],
                            op.roles["A"].attachment,
                            op.roles["B"].attachment,
                            op.vote(slot),
                        )
                    if observe:
                        observe("both_grants", seats, lease, op.e.domain)
                    payload = op.roles["B"].release(grants)
                    need(H(payload) == req.content and payload == data)
                    self.ledger.advance(req, lease, "finished")
                    return payload
            except Unavailable:
                if sealed:
                    raise Rejected("Delivery ambiguous")
                self.ledger.advance(req, lease, "aborted")
            except Exception:
                if not sealed:
                    self.ledger.advance(req, lease, "refused")
                raise
