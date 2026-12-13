# QGL-20261212-01 · Experiment design

All rows link to QGL-20261212-01. Seed label 20261212 identifies deterministic enumeration. Cryptographic fixtures use fresh OS randomness without seeding. Times below are planning estimates. A failed invariant, unexpected rejection, crash or missing result invalidates a run. Keep the failed record and rerun the same inputs after a documented correction. Write a new evidence directory each time.

| ID | Measure | Method | Control | Repetitions | Budget |
|---|---|---|---|---|---|
| PH | Ideal score, maximum six marginal distances and endpoint equality | Existing Quantum Ghost Key density engine with a custom four-round schedule in Python 3.13.7 and NumPy 2.5.4 | Isolated optimum 5/8, direct after inputs and live classical bits | All 16 times 16 input pairs, two c values | 2 minutes CPU |
| EX | Exact integer trajectories and game bound | Independent signed branches and integer Hadamard matrix in Python | 65,536 deterministic responses on one side with optimal opposite response | Full enumeration in two checks | 1 minute CPU |
| NS | Per-attempt parity accuracy | Existing leg model, include erasures as losses | Direct preparation without distribution and local analytic noise equation | Four profiles over the PH inputs | 2 minutes CPU |
| SW | Authenticated release and rejection | Native Python and JavaScript QGP/1 with a volatile third role | Two-share XOR, denial, mismatch, expiry, corrupt or missing contribution, duplicate calls | Three fresh successful exchanges per placement, separate negative controls | 15 minutes CPU |
| ST | Authorization and terminal state | Exhaustive local transition check | Remove the local approval requirement in an abstract negative control | All finite states up to terminal closure | 1 minute CPU |

Stochastic key generation is used only for positive and negative functional checks. The quantum results are computed probabilities. A test count is not a sample of adversary success. No independent timestamp service was used. The digest in lock.json is also embedded in the execution harness.

