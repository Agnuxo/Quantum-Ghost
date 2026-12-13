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

The source distribution preserves the [QGF2.1 / QGF2.2 control](control/Quantum-Ghost-2/README.md) byte for byte. QGF4 adapts its strict transfer, signed pairing and coordinator logic. The new host rules and vector do not modify the inherited algorithm suite.

| External dependency | Authorship | Declared license and retained text |
|---|---|---|
| [cryptography 51.0.1](https://pypi.org/project/cryptography/51.0.1/) | Python Cryptographic Authority and individual contributors | [Apache-2.0 OR BSD-3-Clause](credits/cryptography/LICENSE), [Apache terms](credits/cryptography/LICENSE.APACHE), [BSD terms](credits/cryptography/LICENSE.BSD) |
| [pqcrypto 1.0.0](https://pypi.org/project/pqcrypto/1.0.0/) | Backbone Technologies Ltd. and contributors. The Python wrapper uses Backbone Rust implementations. | [Apache-2.0](credits/pqcrypto/LICENSE) and [NOTICE](credits/pqcrypto/NOTICE) |
| [cffi 2.1.1](https://pypi.org/project/cffi/2.1.1/) | Armin Rigo, Maciej Fijalkowski and contributors | [MIT-0](credits/cffi/LICENSE) |
| [pycparser 3.12](https://pypi.org/project/pycparser/3.12/) | Eli Bendersky and contributors | [BSD-3-Clause](credits/pycparser/LICENSE) |
| [@noble/post-quantum 0.8.0](https://github.com/paulmillr/noble-post-quantum) | Paul Miller and contributors | [MIT](credits/noble-post-quantum/LICENSE) |
| [@noble/curves 2.5.0](https://github.com/paulmillr/noble-curves) | Paul Miller and contributors | [MIT](credits/noble-curves/LICENSE) |
| [@noble/hashes 2.5.0](https://github.com/paulmillr/noble-hashes) | Paul Miller and contributors | [MIT](credits/noble-hashes/LICENSE) |
| [OpenSSL 3.5.8](https://github.com/openssl/openssl/tree/openssl-3.5.8) | The OpenSSL Project Authors and contributors | [Apache-2.0](credits/openssl/LICENSE.txt), optional external provider used for the reported runs |

The [machine-readable inventory](credits/inventory.json) covers these eight named dependencies. We compared the four published Windows wheel digests with PyPI, the three npm archives with the SHA-512 lock entries, and all seven packages' installed notice files with the corresponding archive contents. The OpenSSL digest identifies the local native library only. Published metadata and file agreement do not establish authorship by themselves or audit the dependencies. Additional components inside wheels, interpreters and system libraries need their own review if bundled.

[CPython and its contributors](https://docs.python.org/3/license.html), [Node.js contributors](https://github.com/nodejs/node/blob/main/LICENSE), [SQLite developers](https://sqlite.org/copyright.html) and the [ProVerif team](https://bblanche.gitlabpages.inria.fr/proverif/index.html) provide external runtimes and tools. The ProVerif project lists Bruno Blanchet and Vincent Cheval, with former participants Xavier Allamigeon, Ben Smyth and Marc Sylvestre. No executable, installed dependency, wheel or third-party source library is included. Only the project's own protocol sources, control, research records and notice copies are supplied.

The optional [Pillow project](https://python-pillow.org/) provides the figure renderer, including for the inherited plots. Pillow is a Python Imaging Library fork initiated by Jeffrey ‘Alex’ Clark and maintained by Pillow contributors. Fredrik Lundh and contributors created PIL. See the [Pillow license](https://github.com/python-pillow/Pillow/blob/main/LICENSE). Figure rendering is outside the runtime inventory. Font files are not distributed. The separate PDF uses ReportLab and was checked with PyMuPDF as external document tools.
