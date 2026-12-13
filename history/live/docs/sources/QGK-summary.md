# Quantum Ghost Key

Francisco Angulo de Lafuente · ORCID 0009-0001-1634-7063

A three-round exchange can change a bit read jointly by A and B even when the last traveling qubit looks the same. In the ideal experiment, swapping the first two operations changed the result in every trial. A single prepared pair reproduced the same endpoint. The experiment establishes order sensitivity without establishing exclusive access for the original participants.

| Result | Evidence | Meaning |
|---|---|---|
| Order matters | 0 vs 16,384 odd outcomes | Same final operation and carrier marginal |
| Endpoint is sufficient | 448 settings checked | Maximum probability error 2.78 × 10⁻¹⁶ |
| File recovered | 1,063 identical bytes | Library AES-GCM, synthetic payload only |
| Credentials can be copied | 4,096 of 4,096 accepted | Separate classical possession check |

### What the rounds contribute

A and B can respond to interventions while the protocol runs. Dephasing the traveling qubit reduces ideal phase-read accuracy from 100% to 50% in the fixed XZX circuit. Once the final state is available, a terminal reader gains no additional information from the physical path in this model.

### Observations

Extra round trips cost reliability. Under mild synthetic noise the probability of correct delivery per attempt is 90.78% for three rounds and 99.01% for an already distributed pair. A alone can read C after the first X. Omitting the middle Z still opens the file. An observer with both final measurements can recover the same C.

> Decision    Keep the system as a research demonstrator. The simulation provides no cryptographic certification, proof of identity or evidence of remote presence.

### Review scope

7,340,032 simulated shots, 80 exported circuits and independent numerical cross-checks. The private package includes code, raw records, a local preregistration, an offline viewer and reproduction tools. No hardware run, physical channel, external audit or public release took place.
