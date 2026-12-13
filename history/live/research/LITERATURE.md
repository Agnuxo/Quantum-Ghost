# Prior work and experimental gap

The primary baseline is the entangled inner-product game. Only that row gives the optimum used in our experiment. The other results address different resources, inputs or tasks. Ranking them numerically against the same fraction would have no scientific meaning. These are theoretical problems, without a common evaluation dataset.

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

## Question left for this circuit

The earlier retained-messenger experiment used public settings. This study asks which statistics change when each endpoint chooses a private input after preparation. It tests the exact access property at each ideal gate boundary, distinguishes observation before and after the inputs, and checks whether a live classical channel suffices. The isolated bound is established prior work. No priority claim is made for the circuit or the separation.

Searches covered inner product games, XOR repetition, multipartite secret sharing and multitime processes. OpenAlex and arXiv supplied candidates. The Semantic Scholar requests returned HTTP errors. The bibliography uses independently opened arXiv records, including two 2026 preprints. Archive years are first submission years. The search was targeted and does not establish a comprehensive novelty review.
