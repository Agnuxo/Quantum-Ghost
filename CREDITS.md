# Authors, standards and software provenance

**Francisco Angulo de Lafuente** · [ORCID 0009-0001-1634-7063](https://orcid.org/0009-0001-1634-7063) · Quantum Ghost architecture, project direction and protocol research. The project credit refers to its architecture, integration and experiments. Implementation, testing and writing used AI assistance. The primitives, standards, libraries and verification tools have their own authors. No endorsement is implied.

## Cryptographic lineage

The following lists identify authors of specified submissions or members of named teams. A standard can differ from its source submission. The lists do not assign patents, establish ownership, replace notices or identify every historical contributor.

### ML-KEM-768

NIST standardized ML-KEM in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). The [CRYSTALS-Kyber v3.01 specification](https://pq-crystals.org/kyber/data/kyber-specification-round3-20210131.pdf) credits Roberto Avanzi, Joppe Bos, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, John M. Schanck, Peter Schwabe, Gregor Seiler and Damien Stehlé.

### ML-DSA-65

NIST standardized ML-DSA in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The [CRYSTALS-Dilithium v3.1 specification](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf) credits Shi Bai, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, Peter Schwabe, Gregor Seiler and Damien Stehlé.

### SLH-DSA-SHA2-192f

NIST standardized SLH-DSA in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). The [SPHINCS+ v3.1 specification](https://sphincs.org/data/sphincs%2B-r3.1-specification.pdf) credits Jean-Philippe Aumasson, Daniel J. Bernstein, Ward Beullens, Christoph Dobraunig, Maria Eichlseder, Scott Fluhrer, Stefan-Lukas Gazdag, Andreas Hülsing, Panos Kampanakis, Stefan Kölbl, Tanja Lange, Martin M. Lauridsen, Florian Mendel, Ruben Niederhagen, Christian Rechberger, Joost Rijneveld, Peter Schwabe and Bas Westerbaan.

### HQC

The code uses the exact hqc_192 API in pqcrypto 1.0.0. Its public key is 4,514 bytes and its ciphertext is 8,978 bytes in the measured build. [NIST selected HQC for standardization](https://csrc.nist.gov/pubs/ir/8545/final). Selection does not confer validation or guarantee compatibility with a later standard.

The [HQC project team](https://pqc-hqc.org/team.html) lists Philippe Gaborit, Carlos Aguilar Melchor, Nicolas Aragon, Slim Bettaieb, Loïc Bidoux, Olivier Blazy, Jean-Christophe Deneuville, Edoardo Persichetti, Gilles Zémor, Jurjen Bos, Arnaud Dion, Jérôme Lacan, Jean-Marc Robert, Pascal Véron, Paulo L. Barreto, Santosh Ghosh, Shay Gueron, Tim Güneysu, Rafael Misoczki, Jan Richter-Brokmann, Nicolas Sendrier, Jean-Pierre Tillich and Valentin Vasseur. This is a team roster. It is not a claim that every member wrote the particular implementation in this experiment.

### Other primitives

| Primitive | Credit and reference |
|---|---|
| Curve25519 and X25519 | [Daniel J. Bernstein](https://cr.yp.to/ecdh/curve25519-20060209.pdf). Adam Langley, Mike Hamburg and Sean Turner authored [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748). |
| AES-256 | Joan Daemen and Vincent Rijmen designed [Rijndael](https://csrc.nist.gov/nist-cyber-history/cryptography/chapter). NIST standardized AES in [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final). |
| Galois/Counter Mode | David A. McGrew and John Viega submitted GCM. Morris Dworkin authored [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final). |
| SHA-256 and SHA-384 | SHA-2 family, US National Security Agency design and NIST [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final). |
| HMAC and HKDF | Hugo Krawczyk, Mihir Bellare and Ran Canetti, [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104). Hugo Krawczyk and Pasi Eronen, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869). |

## Implementations and verification tools

The historical QGF4 distribution preserves the [QGF2.1 / QGF2.2 control](history/Quantum-Ghost-QGF4/control/Quantum-Ghost-2/README.md) byte for byte. QGO1 adapts its signed pairing, journals and capsule logic, changes the wire version and adds object records, bilateral observation input and mandatory local verification. The QGF4 snapshot remains an independent control.

| External dependency | Authorship | Declared license and retained text |
|---|---|---|
| [cryptography 51.0.1](https://pypi.org/project/cryptography/51.0.1/) | Python Cryptographic Authority and individual contributors | [Apache-2.0 OR BSD-3-Clause](history/Quantum-Ghost-QGF4/credits/cryptography/LICENSE), [Apache terms](history/Quantum-Ghost-QGF4/credits/cryptography/LICENSE.APACHE), [BSD terms](history/Quantum-Ghost-QGF4/credits/cryptography/LICENSE.BSD) |
| [pqcrypto 1.0.0](https://pypi.org/project/pqcrypto/1.0.0/) | Backbone Technologies Ltd. and contributors. The Python wrapper uses Backbone Rust implementations. | [Apache-2.0](history/Quantum-Ghost-QGF4/credits/pqcrypto/LICENSE) and [NOTICE](history/Quantum-Ghost-QGF4/credits/pqcrypto/NOTICE) |
| [cffi 2.1.1](https://pypi.org/project/cffi/2.1.1/) | Armin Rigo, Maciej Fijalkowski and contributors | [MIT-0](history/Quantum-Ghost-QGF4/credits/cffi/LICENSE) |
| [pycparser 3.12](https://pypi.org/project/pycparser/3.12/) | Eli Bendersky and contributors | [BSD-3-Clause](history/Quantum-Ghost-QGF4/credits/pycparser/LICENSE) |
| [@noble/post-quantum 0.8.0](https://github.com/paulmillr/noble-post-quantum) | Paul Miller and contributors | [MIT](history/Quantum-Ghost-QGF4/credits/noble-post-quantum/LICENSE) |
| [@noble/curves 2.5.0](https://github.com/paulmillr/noble-curves) | Paul Miller and contributors | [MIT](history/Quantum-Ghost-QGF4/credits/noble-curves/LICENSE) |
| [@noble/hashes 2.5.0](https://github.com/paulmillr/noble-hashes) | Paul Miller and contributors | [MIT](history/Quantum-Ghost-QGF4/credits/noble-hashes/LICENSE) |
| [OpenSSL 3.5.8](https://github.com/openssl/openssl/tree/openssl-3.5.8) | The OpenSSL Project Authors and contributors | [Apache-2.0](history/Quantum-Ghost-QGF4/credits/openssl/LICENSE.txt), optional external provider used for the reported runs |

The [machine-readable inventory](history/Quantum-Ghost-QGF4/credits/inventory.json) covers these eight named dependencies. We compared the four published Windows wheel digests with PyPI, the three npm archives with the SHA-512 lock entries, and all seven packages' installed notice files with the corresponding archive contents. The OpenSSL digest identifies the local native library only. Published metadata and file agreement do not establish authorship by themselves or audit the dependencies. Additional components inside wheels, interpreters and system libraries need their own review if bundled.

[CPython and its contributors](https://docs.python.org/3/license.html), [Node.js contributors](https://github.com/nodejs/node/blob/main/LICENSE), [SQLite developers](https://sqlite.org/copyright.html) and the [ProVerif team](https://bblanche.gitlabpages.inria.fr/proverif/index.html) provide external runtimes and tools. The ProVerif project lists Bruno Blanchet and Vincent Cheval, with former participants Xavier Allamigeon, Ben Smyth and Marc Sylvestre. No executable, installed dependency, wheel or third-party source library is included. Historical film, figures, documentation and research records accompany the source.

The optional [Pillow project](https://python-pillow.org/) provides the figure renderer, including for the inherited plots. Pillow is a Python Imaging Library fork initiated by Jeffrey ‘Alex’ Clark and maintained by Pillow contributors. Fredrik Lundh and contributors created PIL. See the [Pillow license](https://github.com/python-pillow/Pillow/blob/main/LICENSE). Figure rendering is outside the runtime inventory. Font files are not distributed. The final GIFs use Pillow. Their renderer requires separately supplied font files.

## Device verification and laboratory tooling

The WebAuthn fixture adapts the project's QGC1 test harness. [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/) credits the W3C Web Authentication Working Group, its editors and contributors. The [FIDO Alliance](https://github.com/fido-alliance) publishes the CTAP specifications. See also [Yubico’s implementation](https://github.com/Yubico/python-fido2). This experiment uses synthetic registration and user verification. It carries no hardware endorsement.

| Component | Origin and terms | Texts retained from the installed distribution |
|---|---|---|
| [fido2 2.3.0](https://pypi.org/project/fido2/2.3.0/) | Yubico AB and contributors. BSD terms and additional included Apache-2.0 and MPL-2.0 texts | [COPYING](notices/fido2/COPYING), [COPYING.APLv2](notices/fido2/COPYING.APLv2), [COPYING.MPLv2](notices/fido2/COPYING.MPLv2) |
| [playwright 1.58.2](https://registry.npmjs.org/playwright/1.58.2) | Microsoft Corporation and contributors, Apache-2.0. Includes Puppeteer-derived code as documented upstream | [LICENSE](notices/playwright/LICENSE), [NOTICE](notices/playwright/NOTICE), [ThirdPartyNotices.txt](notices/playwright/ThirdPartyNotices.txt) |
| [playwright-core 1.58.2](https://registry.npmjs.org/playwright-core/1.58.2) | Microsoft Corporation and contributors, Apache-2.0. Includes Puppeteer-derived code as documented upstream | [LICENSE](notices/playwright-core/LICENSE), [NOTICE](notices/playwright-core/NOTICE), [ThirdPartyNotices.txt](notices/playwright-core/ThirdPartyNotices.txt) |

See the additional [notice index](notices/index.json), [Python hashes](requirements.txt) and [npm integrity lock](package-lock.json). The macOS-only transitive dependency [fsevents](https://registry.npmjs.org/fsevents/2.3.2) is credited to its maintainers and contributors under MIT. It was not installed on Windows. The browser remains an external installation of Microsoft Edge based on Chromium. Its product terms and bundled third-party notices remain separate.

The archived research film and prior programs retain their [original provenance](history/live/NOTICE.md) and [historical reproduction materials](history/live/REPLICATION.md). Those historical texts include dated limitations and predecessor names. The final claims are restricted to [QGO1](SPEC.md). The [QGF4 reuse checklist](history/Quantum-Ghost-QGF4/REUSE.md) records patent and distribution boundaries. This source release provides no legal clearance for a particular jurisdiction, destination, end user or binary bundle.

## Reuse

[MIT](LICENSE) applies to project contributions to the extent rights are held. Keep the copyright and permission notice in copies or substantial portions. Do not relabel an upstream standard, implementation, assessment or mark as a Quantum Ghost invention. Visible credit to Francisco Angulo de Lafuente is appreciated and does not add a license condition. Preserve applicable third-party notices, mark modifications as required and review exact redistribution obligations for bundled dependencies. The release includes neither an installed runtime nor a cryptographic shared library.
