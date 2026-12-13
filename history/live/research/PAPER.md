# What live interaction adds to a three-register secret

Francisco Angulo de Lafuente · 12 December 2026  
Quantum Ghost Live 1.0.0 · QGL-20261212-01 · Experimental research

## Abstract

A fresh four-bit choice on each side raises ideal parity accuracy from an isolated optimum of 62.5% to 100% in the retained-messenger model. The same 100% is attainable with live classical communication. After the inputs become available together, direct preparation reproduces the final quantum state exactly. The evidence supports a benefit from timely communication under an explicit isolation rule. It gives no evidence that a terminal reader can certify a unique history.

A separate software implementation makes recovery conditional on three approvals. All 84 synthetic recoveries succeeded. A separate instrumented run confirmed the rejection point in 168 negative trials. These tests cover two implementations and 28 runtime placements. They have no bearing on the physical existence of a quantum link.

## 1. Introduction

Can late private choices on the retained messenger produce an observable parity correlation that no directly prepared state with local readout and no post-input communication can reproduce, while each proper register subset still hides the encoded bit at every modeled gate boundary?

The earlier Ghost Register Study (docs/PREVIOUS.md) on the Quantum Ghost Key circuit used a public schedule and a retained messenger. The endpoint could always be prepared directly. We introduce private inputs after preparation and separate two questions. Can a pair of isolated responders predict the required parity? Can a reader of the final state infer the path that produced it? These tasks have different answers.

The central practical issue is custody. Three registers can be distributed across two devices. If those devices jointly expose all registers, losing one party’s permission is different from losing one share. We therefore also implement a distinct software profile with a separately controlled temporary custodian. The approval service has no dependency on the physics result.

## Main finding

| Information and resources | Ideal success |
|---|---:|
| Isolated responders with any prior quantum state | 62.5% maximum |
| Live messenger with four round trips | 100% |
| Live classical messages in the same slots | 100% |
| Direct preparation after input disclosure | 100% |

The isolated score and the live score differ by 37.5 percentage points. The advantage over a classical channel with a matched opportunity to communicate is zero.

---

## 2. Related work

The inner-product game supplies the quantitative comparison. The other papers study different tasks. A security parameter, a game score and a communication cost cannot be pooled into one ranking. Links point to the source records. Full metadata is supplied in sources.bib.

| Preprint | Approach | Metric | Comparison and scope |
|---|---|---|---|
| [1107.4031](https://arxiv.org/abs/1107.4031) | Inner product game | Bias bound | For n uniform input bits on each side the bias is at most 2^(-n/2). At n=4 the success ceiling is 5/8. |
| [quant-ph/0608146](https://arxiv.org/abs/quant-ph/0608146) | Two-player XOR games | All-win probability | The entangled optimum multiplies on independent parallel games. No use as a device error rate. |
| [quant-ph/9708019](https://arxiv.org/abs/quant-ph/9708019) | Communication complexity | Resources after inputs | Prior entanglement does not generally remove communication for binary inner product. |
| [quant-ph/0404076](https://arxiv.org/abs/quant-ph/0404076) | Entangled game strategies | Optimal quantum correlations | Vector representations give dimension-independent bounds. |
| [quant-ph/0610097](https://arxiv.org/abs/quant-ph/0610097) | Distributed nonlocal computation | Winning probability | Locally hidden input shares can eliminate an entangled advantage. Here each player knows its own input. |
| [1303.2849](https://arxiv.org/abs/1303.2849) | Bell nonlocality review | Game assumptions | Communication and input independence decide which correlation bound applies. |
| [0904.4483](https://arxiv.org/abs/0904.4483) | Quantum networks | Causal order | Distinguish a network with input ports from a state at the output. |
| [1801.09811](https://arxiv.org/abs/1801.09811) | Multitime processes | Conditional independence | Identify which interventions and histories the observer can access. |
| [0707.4428](https://arxiv.org/abs/0707.4428) | GHZ reductions | Distinguishability | Global relative phase can be absent from every proper subsystem. |
| [quant-ph/9806063](https://arxiv.org/abs/quant-ph/9806063) | Quantum secret sharing | Authorized reconstruction | Three-party GHZ correlations support joint decoding under a specified protocol. |
| [0808.1532](https://arxiv.org/abs/0808.1532) | Graph state sharing | Access structure | Separate a classical bit encoded in a graph state from an arbitrary unknown quantum state. |
| [quant-ph/9901025](https://arxiv.org/abs/quant-ph/9901025) | Threshold quantum sharing | No-cloning restriction | An unknown quantum secret has stronger reconstruction requirements than our chosen bit. |
| [1506.08458](https://arxiv.org/abs/1506.08458) | Finite-key security | Secrecy and correctness | Key generation requires explicit adversarial and finite-resource analysis. |
| [2609.13367](https://arxiv.org/abs/2609.13367) | GHZ sharing with dishonest participants | Multipartite security | Composable key security requires a specific proof and source assumptions. |
| [2609.05122](https://arxiv.org/abs/2609.05122) | Noisy shared entanglement | Game performance | The noise channel matters. Our four synthetic profiles have different assumptions. |

## Scope of the contribution

The GHZ encoding, inner-product bound and XOR sharing are established ideas. The contribution here is a reproducible test of the retained messenger under late inputs, paired with a separate interoperable release experiment. The comparison holds the challenge distribution fixed and exposes exactly when access to communication changes. No claim of priority or general quantum superiority is made.

---

## 3. Method and proof

A trusted source chooses an independent fair bit c and loads a three-qubit Greenberger-Horne-Zeilinger state with relative sign determined by c. A holds its data qubit and messenger M. B holds the other data qubit. Independent uniform four-bit inputs x and y are assigned to A and B after loading. The required output parity is c XOR f, where f is the binary inner product of x and y. A outputs its local measurement parity a XOR m. B outputs b. A trusted evaluator checks their XOR. All trials count, including losses.

### 3.1 Live circuit

For each position i, starting at the most significant bit, A flips M if x_i is one and sends M to B. If y_i is one, B applies Z to B followed by controlled Z between M and B. B returns M. A undoes its flip. Zero settings occupy the same slots. All three final measurements use the X basis.

```text
Loaded state       ( |000> + (-1)^c |111> ) / sqrt(2)
Before B's gates   ( |00x> + (-1)^t |11(1 XOR x)> ) / sqrt(2)
At return          ( |00x> + (-1)^(t XOR xy) |11(1 XOR x)> ) / sqrt(2)
After undo at A    ( |000> + (-1)^(t XOR xy) |111> ) / sqrt(2)
Final readout      a XOR b XOR m = c XOR f(x,y)
```

Here x and y in the middle two lines are single-round bits and t is the incoming phase label. On the second branch, Z contributes y and controlled Z contributes y times (1 XOR x). The net phase flip is xy. The first branch is unaffected. Induction gives the stated final parity. Every ideal intermediate pair of basis strings differs in all three positions. Tracing over any one qubit removes both cross terms involving c. For fixed inputs and an observer with a single snapshot, each proper subset therefore has trace distance zero between the two encoded values. The full states are orthogonal.

### 3.2 Bound for separated answers

Give the isolated responders even the value of c. They can absorb it in one output. Let N = 16, and let H[x,y] be the sign of the desired inner-product parity. Direct summation gives H transpose times H equal to N times the identity. For any prior shared quantum state, binary local outcomes have correlations given by real inner products of vectors u_x and v_y of norm at most one. To see this, purify the state, apply each local observable to the common state and take the real part of the resulting inner products.

---

## 3.3 Certificate and interpretation

Write S_y as the sum over x of H[x,y] times u_x. Orthogonality implies that the sum of squared norms of S_y is N times the sum of squared norms of u_x, hence at most N squared. Cauchy-Schwarz bounds the sum of inner products with v_y by N to the power 3/2. Dividing by N squared gives a bias at most 1/4 and success at most 5/8.

For four bits, both isolated parties can attain the bound using their local functions g(z) = (z1 AND z2) XOR (z3 AND z4), with c absorbed on one side. Exhaustive maximization over all 65,536 sign functions for one role with a best response on the other confirms 160 successes in 256 input pairs. There were 896 maximizing functions for the first role. The quantum upper bound follows from the proof, independently of this classical enumeration.

### 3.4 Direct and matched controls

After disclosure a source can prepare the same GHZ state with sign c XOR f. If two density matrices are identical, the probability of every final measurement outcome is identical by the Born rule. No terminal measurement on the same registers can certify which history occurred.

For a matched communication control, start with three classical bits whose XOR is c. A transmits x_i in each outbound slot. B adds x_i AND y_i to its local parity and can return a dummy bit. This uses the same slot count and gives the same checked parity. It does not purport to reproduce every quantum measurement. The score therefore witnesses a failure of the isolated model under its assumptions. It cannot certify a quantum resource, identify a device or identify the implementation used.

## 4. Experimental setup

This is a CPU simulation of an unvalidated physical model. We checked all 256 input pairs, each encoded value and four noise profiles. The 25 ideal cuts per input pair comprise the loaded state and six gate or transmission boundaries per round. Each cut compares the two states on all six nonempty proper subsets. Model probabilities use density matrices, an independent signed-branch calculation and an integer game certificate. Numeric tolerance is 1e-10. No shot sampling was used.

Registered success required a gain of at least 0.3749999999, with all ideal access checks passing. A gain at or below 0.37 refuted the prediction. The intermediate interval was inconclusive. The primary evidence is the archived finite population. The plan was locked locally before execution. Its content identifier supplies no third-party timestamp.

---

## 5. Results

The ideal gain is exactly 3/8 by the algebraic calculation. The density calculation gave 0.37499999999999956. For 6,400 ideal input-pair cuts the observed maximum proper-subset distance was 0.0, minimum full distance 1.0 and maximum final distance from informed direct preparation 0.0 (evidence/audit/numeric.json). The branch proof separately establishes exact equality. The registered hypothesis is supported within the model.

### 5.1 Noise and loss

| Profile | Arrival | Correct if delivered | Correct per attempt | Direct, informed |
|---|---:|---:|---:|---:|
| Ideal | 100.00% | 100.00% | 100.00% | 100.00% |
| Mild | 92.27% | 95.14% | 87.79% | 98.51% |
| Loss only | 78.37% | 100.00% | 78.37% | 100.00% |
| Stress | 60.96% | 77.15% | 47.03% | 94.24% |

Each profile specifies per-leg messenger replacement p by an uncorrelated maximally mixed qubit I/2, a phase flip d on A per leg, erasure l per leg and a flip e per readout bit. Values (p,d,l,e) are (0,0,0,0), (0.005,0.002,0.01,0.005), (0,0,0.03,0) and (0.04,0.01,0.06,0.02) respectively. The direct comparator starts with the state already prepared and pays readout error only. Its initial distribution cost is excluded.

```text
P(arrive) = (1-l)^8
P(correct | arrive) = [1 + (1-p)^8 (1-2d)^8 (1-2e)^3] / 2
P(correct per attempt) = P(arrive) times P(correct | arrive)
```

Replacing M destroys the phase term, a single phase or readout flip changes its sign, and independent effects multiply. Exact rational arithmetic on independent errors agrees with the simulator. Under stress the per-attempt score falls below 62.5%, while success given delivery remains above it. The ceiling remains an upper bound for isolated responders and does not constitute a hardware performance prediction.

### 5.2 Statistical scope

The primary result covers a finite population and has no sampling error. Bootstrap intervals, sample tests and fitted effect sizes would misrepresent that design. The remaining uncertainty is in implementation, assumptions, noise and applicability to physical systems. The three calculations cross-check one model and are internal to this project.

---

## 6. A separate software implementation

The QGL1 profile (docs/PROTOCOL.md, sections 4 and 5) defines every step and approval ticket. Sender A encrypts one synthetic object with a fresh AES-256-GCM key. It generates two uniform 32-byte shares U and V. S is the XOR of K, U and V. The recipient B receives V and the encrypted envelope. W receives S. The sender retains U until its local decision. Two bare shares are independent of K before conditioning on an envelope or additional observations. The sender knows the original plaintext and key. The encrypted object has computational protection subject to its cipher and endpoint assumptions.

Three mutually authenticated QGP/1 sessions (base/SPEC.md) carry eleven records. A and B must approve the same digest and fresh challenge before W can exercise its separate approval. W then emits one grant to B. The recipient verifies the object and stages it until the final local closure. There is no durable key service. The reference profile limits objects to 1 through 16,000 bytes and adds 29,679 bytes per operation before identifier distribution, outer framing, transport, trust setup and retransmission.

| Software observation | Result | Interpretation |
|---|---:|---|
| Role placements | 28 | Four JavaScript hosts and two Python environments |
| Clean recoveries | 84 / 84 | 477,792 synthetic bytes checked by digest |
| Negative cases | 168 / 168 | Six required rejections per placement |
| Second reads rejected | 84 / 84 | Per live recipient instance |
| Abstract release model | 33 states | No approval or single-use violation |
| Omitted W approval | 5 violations | Deliberately weakened model, 40 states |

Node.js, Chromium through Edge, Firefox and WebKit ran on Windows. One JavaScript role and two native Python peers were permuted across three roles and two Python environments. Four additional placements used JavaScript alone. Each placement handled fresh 1, 1,063 and 16,000 byte fixtures. The negative cases omitted each approval, changed a W ticket, altered the grant and repeated a record. An instrumented repetition matched all 168 expected rejection events by step, role and operation (evidence/audit/rejection-trace.json). It is counted separately. Consent was scripted.

In a supplemental comparison, both the two-share and three-share rules reconstructed all three test sizes with all required shares. The two-share rule worked without W. Aborting W just before step 10 in QGL1 blocked all three grants and all three reads (evidence/audit/custody.json). Regression tests also covered expiry, lost grants, altered fields and repeat requests.

The finite model explores 297 labeled transitions under a serialized abstraction with authenticated steps. It includes abort, expiry and incomplete delivery. It is an independent statement of the intended guard logic. It omits arbitrary network schedules, cryptographic compromise and process recovery. It is not a proof of the libraries.

---

## 7. Discussion and limitations

### What is indispensable?

For the phase experiment a reader lacking one register at a single ideal cut has no information about the chosen phase bit under the specified prior. The encoder has that bit before loading. Any reader given all three outcomes and the correction can recover it. The game tests prediction of a correlation using separated answers. A trusted evaluator with both inputs can reproduce the target. Communication or input leakage closes the distinction. The parity of B and M on arrival can reveal x_i. The input labels are initially private, without a guarantee that they stay private during the exchange.

A software witness controls a separate classical share. Keeping the share volatile makes loss permanent if a new transaction cannot be created. Independent authority requires genuine separation of control. The sender could retain the key, colluding operators can share their records, and managed runtimes do not guarantee physical erasure. No witness can withdraw bytes already delivered. A local process cannot certify a person’s identity, presence or location.

### Limits of the evidence

The physical model excludes continuous gate dynamics, coherent observers across multiple times, untrusted preparation, hardware side channels, real clocks, cross-device deployment and corrective distillation. There is no quantum key generation, secure laboratory link or hardware attestation. Software interoperability used local test transports and scripted consent. WebKit on Windows cannot establish compatibility with Safari on Apple hardware. A device-independent proof, a review of concurrent sessions and independent cryptographic analysis remain open.

## 8. Conclusion

Live messages beat the isolated, pre-input bound under the declared timing assumptions. A matched live classical channel suffices. Preparing the state after disclosure reproduces the observation exactly. The software profile provides a separately testable release rule when a trusted witness is genuinely independent. None of these results implies a uniquely identifiable history or a production security guarantee.

## Reproducibility

Windows 10 AMD64, Intel Core i9-7900X, 10 CPU cores, 34,013,556,736 bytes RAM. Python 3.13.7, NumPy 2.5.4, cryptography 51.0.1 and Node 22.18.0. Linux peers used Python 3.10.12 on Ubuntu under WSL 2. The seed label is 20261212. The physics calculation uses no random sampling. Software tests use fresh platform randomness. No GPU was used. The dated environment, raw hashes, complete bibliography and executable instructions accompany this paper.
