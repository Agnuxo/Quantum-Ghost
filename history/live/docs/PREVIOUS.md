# Can the messenger keep a third contribution alive?

**Quantum Ghost Key · Three-register study · 12 December 2026**  
Original architecture and project — [Francisco Angulo de Lafuente](https://orcid.org/0009-0001-1634-7063) · MIT · Research only

For a single chosen classical bit, keeping the messenger coherent and changing the X operation hid the bit from every pair of registers at every modeled cut in 254 of 254 ideal schedules. All three X measurements recovered the bit exactly after a public correction. A direct three-qubit preparation matched every final state. The study found no need for the round trips to reproduce the endpoint.

This CPU calculation extends the Quantum Ghost Key 1.0.0 simulator in isolation. QGP/1 0.1.0 is unchanged. No communications system, cryptographic key, physical device, location or identity was tested.

## What changes in the original circuit

A and B are data qubits. M is a traveling qubit. The input c is an equally likely bit known to a trusted encoder. A schedule is public and independent of c. All three qubits are ordered A, B, M.

The source prepares a phase pair on A and B and initializes M to zero. A CNOT from A to M loads the messenger. The bit already exists at the source. Before the load, A and B together can distinguish it. The access test starts immediately **after** the load.

| Variant | Treatment of M | X instruction at B | Z instruction at B |
|---|---|---|---|
| Original | Load and unload every round | Flip B if M is one | CZ on M and B |
| Hold | Load once, retain M | Flip B if M is one | CZ on M and B |
| Flip only | Original load and unload | Flip M directly | CZ on M and B |
| Hold and flip | Load once, retain M | Flip M directly | CZ on M and B |

The original unload is CNOT from A to M. In the flip-only control this can leave a public offset on M. The held circuits carry M on two modeled legs per letter. A performs no intermediate gate between held rounds. The specimen omits physical source preparation and distribution costs.

## Results

For each of 254 nonempty X,Z words of length one through seven, the code propagates density matrices for both possible bits. Each snapshot is checked on A, B, M, AB, AM and BM at the first load and after all subsequent gates and modeled legs up to the final readout. A qualifying word requires all six distances to be zero throughout, full distinguishability at the end and perfect corrected three-X parity. Numeric tolerance is 1e-10. Counting the two bit values as a comparison gives 25,116 cuts over 1,016 paths. These counts describe exhaustive model checks within the listed choices, without independent random trials.

| Circuit | No proper subset distinguishes c at any checked cut | Qualifying words | A alone distinguishes c at some cut |
|---|---:|---:|---:|
| Original | 0 / 254 | 0 / 254 | 247 / 254 |
| Hold | 7 / 254 | 7 / 254 | 0 / 254 |
| Flip only | 0 / 254 | 0 / 254 | 0 / 254 |
| Hold and flip | 254 / 254 | 254 / 254 | 0 / 254 |

The original was built for two-qubit readout. Its zero here is specific to the stricter three-register criterion. The earlier 127 of 255 count measured A at the endpoint only and included the empty word. For the new all-cut test, any first X in the original sequence yields a point where A alone suffices after unloading. Only the seven all-Z words lack an X.

## Why this works

For equally likely inputs the optimal single-copy decision probability is (1 + D)/2, where D is half the trace norm of the difference of the two states available to the reader. Zero gives a random guess. One gives perfect discrimination.

For the combined variant let u be the parity of the number of X operations and s the parity of the number of Z operations reached with an even X count. Both start at zero. At each ideal cut after loading, the state is

```text
(|0,0,u> + (-1)^(c XOR s) |1,1,1 XOR u>) / sqrt(2)
```

An X flips u. A CZ changes s only if u is zero. Every omitted qubit differs between the two branches. Tracing out any of them removes the cross terms containing the sign. This proves the proper-subset result in the ideal gate model for arbitrary finite words of these operations. The enumeration is a bounded implementation check.

Measuring all three qubits in X gives outcome bits a, b and m. The decoder computes

```text
c = a XOR b XOR m XOR s
```

For XZX the correction is zero. For ZXX it is one. The order can influence the result, but only u and s are needed to prepare the endpoint. Preparing the GHZ state directly with those two parameters had trace distance zero from every computed endpoint.

## What happens at release

| Access in the combined ideal variant | Optimal success for c |
|---|---:|
| Any proper subset at one modeled cut after loading and before readout | 50% |
| AB after losing M or withholding its X outcome | 50% |
| AB with the X outcome of M | 100% |
| AB after coherently unloading M with CNOT from A | 100% |
| All three after completely dephasing M in the computational basis | 50% |

A and B are **register names**, not a count of independent custodians. A device holding A and M plus a second device holding B collectively have all three registers. A reader who obtains all three outcomes can recover the same bit. Releasing m is irreversible for anyone who records the three outcomes. Losing M before any release makes the bit unavailable from the remaining pair. The study assumes no private side information and no access spanning multiple times. It excludes continuous gate dynamics and active interventions.

A classical control draws two uniform bits a,b and sets m to c XOR s XOR a XOR b. It reproduces all eight X-basis outcome probabilities to within 1.2e-16 for every tested word and bit. This comparison concerns one measurement basis. Demonstrating a quantum resource would require additional measurements. No fresh key entropy or advantage over classical sharing follows from this readout.

## Cost of travel

Probability of a correct readout per attempt in the synthetic model, including erasures. XZX and ZXX gave the same rates. The original uses two output bits and a different access rule.

| Profile | Original | Hold and flip | Direct GHZ | GHZ with six idle intervals |
|---|---:|---:|---:|---:|
| Ideal | 100% | 100% | 100% | 100% |
| Mild | 90.78% | 90.34% | 98.51% | 97.36% |
| Stress | 56.54% | 55.65% | 94.24% | 89.19% |
| Loss only | 83.30% | 83.30% | 100% | 100% |

Each profile in profiles.json gives the carrier replacement probability per leg, the A phase-flip probability per interval, erasure per leg and the readout flip probability per output bit. Errors are independent. In the mild profile these are 0.5%, 0.2%, 1% and 0.5%. Direct GHZ starts already distributed. These values are exact model expectations up to rounding. Hardware data and end-to-end network costs remain unknown.

## Where the architecture can go next

1. **Three physical contributions.** Define exactly who holds M before release. If neither endpoint may control it, supply a genuinely separate custodian or constrained physical resource. Specify release authorization, abort, loss and recovery. Once the classical result m is disclosed the access boundary changes.
2. **Portable software.** Use the QGP/1 references only as a candidate authenticated channel. Test a new session requiring live contributions from both endpoints against a reader of prior public traffic. Treat complete copies of both live endpoint states as a separate threat. Software deriving a value from those states alone cannot make that value independent of them.
3. **Value of interaction.** Introduce private, fresh choices during the run, then compare with a direct preparation receiving the same private inputs, timing and resources. Require an explicit metric such as agreement after loss or information available to a specified observer. Keep the simpler route if there is no measurable advantage.

## Reproduce

Python 3.13.7 and NumPy 2.5.4 were used on Windows. Use a clean virtual environment.

```sh
python -m pip install -r requirements.txt
python -B study.py rerun
python -B verify.py rerun
python -B verify.py evidence
```

The supplied quantum.py is unchanged from the MIT-licensed Quantum Ghost Key 1.0.0 release, file lfc/quantum.py. Its SHA-256 digest and the local plan digest are checked by study.py. The phase recurrence adapts that release's lfc/extension.py. The new verify.py uses integer branch updates and signed Hadamard paths for the ideal states, plus an independent probability calculation for noise. This is an internal cross-check. The CSV files contain all route totals, release tests and noise results. The script records the first revealing cut and maximum distances rather than every intermediate matrix.

## Sources and scope

The three-qubit family is an established GHZ construction. [Hillery, Bužek and Berthiaume](https://doi.org/10.1103/PhysRevA.59.1829) discuss quantum secret sharing. [Walck and Lyons](https://arxiv.org/abs/0707.4428) characterize the reduced-state ambiguity of generalized GHZ states. This study applies those ideas to the author's messenger circuit. It makes no claim to a new cryptographic primitive. The distinction between a state calculation and a secure key protocol is illustrated by [Tomamichel and Leverrier](https://arxiv.org/abs/1506.08458).

### Local source records in the ZIP

- [Earlier simulator results](sources/QGK-summary.md) and [unchanged simulator engine](quantum.py) from Quantum-Ghost-Key-1.0.0-Private-Audit.zip. Archive SHA-256 is 4392e53948c16bd5b14f2640d7b00f13b775662026bb847f99733589989c8c39.
- [Experimental QGP/1 specification](sources/QGP-SPEC.md) and [security assumptions](sources/QGP-SECURITY.md) from Quantum-Ghost-Protocol-0.1.0.zip. Archive SHA-256 is 807268c7a6bc0594ae4da74a96fdc4cbfda643060104b2c0c47c1d51ded5f02f.

All three documents are unchanged historical records. The symbol C in the QGP/1 specification denotes a 32-byte session secret. The variable c in this study denotes a single chosen classical bit. No integration between them was assumed. The unsigned SHA256SUMS.txt lists the supplied files for reproducibility.
