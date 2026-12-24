# Threat model

This document states what pqbox protects and what it does not. It covers the Rust core, the CLI,
and the Python and JavaScript bindings.

## Assets and adversaries

pqbox protects the confidentiality and integrity of messages, and the authenticity of signed
data, against:

- a network or storage adversary who records ciphertexts today and may later run a
  cryptographically relevant quantum computer ("harvest now, decrypt later");
- an adversary who can break one family of assumptions, as long as the suite still has a
  component outside that family (see the table below);
- an adversary who feeds pqbox arbitrary bytes as keys, ciphertexts, sealed boxes or signatures.

## What each suite survives

The table assumes the remaining components are secure and correctly implemented.

| Break of… | `xwing` (compat) | `pqbox-max` (default) | `pqbox-paranoid` | `pqbox-hqc` (experimental) |
|---|---|---|---|---|
| 256-bit elliptic curves (X25519, Ed25519, P-256) | yes (rests on ML-KEM-768 / ML-DSA-65) | yes (P-384 + ML-KEM-1024 / ML-DSA-87) | yes | yes |
| All elliptic curves, including P-384 (e.g. a quantum computer) | yes (rests on ML-KEM-768 / ML-DSA-65) | yes (rests on ML-KEM-1024 / ML-DSA-87) | yes | yes |
| Module lattices (ML-KEM, ML-DSA) | no (falls back to X25519 / Ed25519 only) | no (falls back to P-384 only) | yes (Classic McEliece, SLH-DSA, P-384) | KEM: HQC-256 + P-384; signatures: P-384 only |
| Lattices **and** elliptic curves together | no | no | yes (Classic McEliece, SLH-DSA) | KEM: HQC-256 only, if secure; signatures: no |
| SHA-3 / SHAKE (all combiners use SHA3-256) | no | no | no | no |

About the NSA advisory of December 2, 2026 (PP-26-4956):

- It advises an immediate move to post-quantum cryptography.
- It keeps P-384 and RSA-3072 as interim classical choices.
- It lists elliptic curves other than P-384/P-521, and EdDSA, among the algorithms to inventory and
  replace.

The advisory does not say that 256-bit curves are broken. Some cryptographers infer a classical
weakness from it, but no attack has been published. pqbox therefore:

- uses P-384 as the classical half of its default and experimental suites;
- keeps X25519/Ed25519 only in the `xwing` compat suite, whose security rests on ML-KEM-768 and
  ML-DSA-65.

## Recent research (2026)

What the published research of 2026 on ML-KEM, ML-DSA and X-Wing means for pqbox. The Classic
McEliece results are covered with `pqbox-paranoid` below.

### Joint statement on undisclosed cryptographic weaknesses (December 5, 2026)

In their [joint statement](https://openai.com/index/joint-statement-recent-advances-cryptography/),
OpenAI and Anthropic say they independently found weaknesses in the mathematics behind some
cryptography deployed on the internet. The statement describes findings distinct from the
published lattice papers below and says the NIST post-quantum standards are unaffected. It does
not identify the affected algorithms or disclose methods, so it is not evidence that any
particular curve (including P-384), RSA parameter set, or pqbox suite has been broken.

[NIST's December 3 statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
likewise maintains confidence in its PQC standards while urging accelerated migration.
For pqbox this supports retaining Max as the recommended default, treating the classical
component as defense in depth, and evaluating diversification across PQ families without
silently changing existing formats or claiming the experimental HQC draft is covered by those
assurances.

### Quantum algorithms for module lattices (November 30, 2026)

On November 30, 2026, Anthropic published four papers, with a Lean 4 formalization, whose lead
paper ("Galactic quasi-polynomial quantum algorithms for integral and module lattices") gives a
quantum algorithm for search Module-LWE and Module-SIS over power-of-two cyclotomic rings. What
the sources below report:

- The algorithm runs in quasi-polynomial time when the module rank is fixed; the Cryptography
  Incident Review Group (CIRG), as cited by CSA, states its running time as n^(poly(k)·log n) for
  rank-k module lattices over rings of degree n. Its advantage grows with the ring degree n. ML-KEM and
  ML-DSA fix n = 256 and raise their security level through the rank k, so at the standardized
  parameters it is much slower than the attacks already known (CSA).
- The papers call the algorithms "galactic" and "not practical for the parameter sets of ML-KEM and
  ML-DSA". Trail of Bits cites an "extremely conservative estimate" of more than 2^1000 operations;
  CIRG adds that even 2^1000 quantum operations fall far short of the cost for ML-KEM-512 and
  ML-DSA-44, the smallest parameter sets.
- Neither source says ML-KEM or ML-DSA is broken. Trail of Bits notes that a new line of attack
  usually improves quickly, and that cryptographers are studying whether this one can become
  practical.

What they advise:

- [Trail of Bits](https://blog.trailofbits.com/2026/12/01/answering-your-questions-about-anthropics-lattice-cryptography-results/)
  (December 1, 2026): no immediate action for systems that use ML-KEM or ML-DSA (rushing to rotate
  keys is the greater risk); the post-quantum transition still needs to happen; build in
  cryptographic agility in case standards bodies change their recommendations.
- [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-lattice-confidence-crypto-agility-20261202/)
  (December 2, 2026), following CIRG: continue the migration without pause; select the highest
  security level each application supports (ML-KEM-768 or ML-KEM-1024, ML-DSA-65 or ML-DSA-87);
  build crypto-agility. It also notes that a classical-plus-lattice hybrid guards against
  implementation flaws and classical breaks of the lattice half, not against a quantum attack on
  lattices, since a quantum computer able to run one would also break the elliptic-curve half;
  for that it recommends hybrids across different post-quantum families.

What this means for pqbox:

- `pqbox-max`, the default, already uses the highest parameter sets, ML-KEM-1024 and ML-DSA-87.
  Nothing changes in the formats or the defaults.
- Its P-384 half keeps classical security if ML-KEM or ML-DSA falls to a classical attack or an
  implementation flaw. It is no fallback against a quantum attack on lattices, because the same
  quantum computer would break P-384: the "Module lattices" row above holds only for a classical
  break.
- `xwing` (ML-KEM-768, ML-DSA-65) stays a compat suite, never the default.
- pqbox has no production-ready cross-family suite to recommend today: `pqbox-hqc` is
  experimental (pinned draft backend), and `pqbox-paranoid` has the Classic McEliece caveat below.
- Every object carries its suite id, so a new suite (other parameters or algorithms) can be added
  next to the existing ones without breaking them.

### Implementation attacks on ML-KEM and ML-DSA (2026)

| Paper | What it attacks | pqbox |
|---|---|---|
| [ePrint 2026/1682](https://eprint.iacr.org/2026/1682) | wolfSSL's hand-written SIMD decapsulation compared only part of the re-encrypted ciphertext (1,536 of 1,568 bytes on AVX2, about half on NEON); varying the unchecked bytes recovers the ML-KEM-1024 secret key (10^5 to 10^6 queries) | Not affected: see below |
| [ePrint 2026/2766](https://eprint.iacr.org/2026/2766) | A single fault during ML-KEM key generation, then decapsulation failures on chosen encapsulations, recover the key (shown with an overclock fault on an Arm Cortex-M4) | Out of scope: physical fault injection |
| [ePrint 2026/2069](https://eprint.iacr.org/2026/2069) | A clock glitch in the Booleanisation step of the ciphertext comparison makes decapsulation accept any ciphertext, which recovers the key (Cortex-M4; pqm4, PQClean and reference code) | Out of scope: physical fault injection |
| [ePrint 2026/2137](https://eprint.iacr.org/2026/2137) | One power trace of ML-KEM key generation (pqm4 on a Cortex-M4) leaks enough of the secret to recover it | Out of scope: power analysis |
| [ePrint 2026/1344](https://eprint.iacr.org/2026/1344) | One fault in the challenge sampling of **deterministic** ML-DSA (and HAETAE) recovers the signing key | Physical fault injection, out of scope; pqbox signs in hedged mode, not deterministic |

- **Full ciphertext comparison** (2026/1682). Max, Paranoid and HQC decapsulate
  ML-KEM-1024 with `libcrux-ml-kem`'s portable code, whatever features the build enables (no SIMD
  code is compiled). Its decapsulation compares every byte of the received and re-encrypted
  ciphertexts in one constant-time loop (`compare` in `constant_time_ops.rs`, whose F*
  postcondition is equality of the whole slices), then picks the real or the implicit-rejection
  secret. The `xwing` suite uses RustCrypto's `ml-kem`, which compares the whole ciphertext with
  `ct_eq` and selects with `ct_select` (`decapsulation_key.rs`). A unit test
  (`kem::tests::mlkem_ciphertext_tail_is_checked`) flips bits in the last 32 bytes of the ML-KEM
  ciphertext of every suite and requires an unrelated secret; the Wycheproof ML-KEM decapsulation
  vectors run through both implementations.
- **Hedged ML-DSA signing** (2026/1344). Every ML-DSA signature draws a fresh 32-byte `rnd` from the
  RNG it is given (`sign_randomized`, FIPS 204's hedged variant); the CLI and the Python and
  JavaScript bindings always pass the operating system's RNG. The paper's attack is stated for
  deterministic ML-DSA. A Rust caller who passes a deterministic RNG gets deterministic signatures.
- **Fault injection and power analysis** (2026/2766, 2026/2069, 2026/2137, 2026/1344) need an
  attacker who can glitch the device or measure its power while it runs. pqbox targets
  general-purpose computers and WebAssembly, not microcontrollers. pqbox implements no
  countermeasure against these attacks and relies on none from the crates it uses (see
  [What is not protected](#what-is-not-protected), side channels). Run pqbox where an attacker cannot reach the hardware, or use a hardened implementation (a
  secure element or an HSM) instead.

### X-Wing is still a draft

X-Wing, the KEM of the `xwing` compat suite, is specified by an Internet-Draft
([draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/),
September 23, 2026, submitted to the Independent Submission stream), not an RFC. pqbox uses the
`x-wing` crate 0.1.1, which states that it implements draft -06, and checks it against the test
vectors the crate ships. Until X-Wing is an RFC, `xwing` objects interoperate with tools that
implement the same construction, not with a standard.

## Sizes and timings by suite

Sizes are serialized objects, header included. Timings are criterion medians from
`cargo bench -p pqbox` on one laptop (Apple M5, rustc 1.99.0, release build); see the README for details.

| Suite | KEM public key | KEM secret key | KEM ciphertext | Sealed-box overhead | Signing public key | Signing secret key | Signature |
|---|---:|---:|---:|---:|---:|---:|---:|
| `xwing` | 1,222 B | 38 B | 1,126 B | 1,166 B | 1,990 B | 70 B | 3,379 B |
| `pqbox-max` | 1,671 B | 118 B | 1,671 B | 1,711 B | 2,695 B | 86 B | 4,729 B |
| `pqbox-paranoid` | 1,359,495 B | 1,372,094 B | 1,879 B | 1,919 B | 2,759 B | 214 B | 34,521 B |
| `pqbox-hqc` | 8,908 B | 150 B | 16,092 B | 16,132 B | 2,695 B | 86 B | 4,729 B |

| Suite | KEM keygen | Encapsulate | Decapsulate | Seal 1 KiB | Open 1 KiB | Sign keygen | Sign | Verify |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `xwing` | 53 µs | 50 µs | 80 µs | 54 µs | 83 µs | 264 µs | 378 µs | 61 µs |
| `pqbox-max` | 401 µs | 733 µs | 759 µs | 738 µs | 763 µs | 730 µs | 775 µs | 446 µs |
| `pqbox-paranoid` | 966.99 ms | 1.13 ms | 62.03 ms | 2.37 ms | 62.98 ms | 37.48 ms | 435.01 ms | 1.06 ms |

Paranoid KEM key generation varies a lot from run to run (0.74 s to 1.20 s here), because Classic
McEliece retries until it finds a usable key. In WebAssembly under Node 24, the paranoid KEM key
generation took 6.5 to 11.6 s. Symmetric primitives on 64 KiB:
XChaCha20-Poly1305 62 µs, AES-256-GCM 14 µs, SHA-256 20 µs, SHA3-256 59 µs, BLAKE3 26 µs.

`pqbox-paranoid` is **experimental**: its SLH-DSA half comes from `slh-dsa` 0.2.0, a pre-1.0 crate
that has not been audited. The Rust crates compile it only with the `paranoid` cargo feature (off by default); the
Python wheels and the npm package include it.

`pqbox-paranoid` is also **not recommended for new keys**. BSI's
[Notes on recent developments concerning Classic McEliece](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.html)
(1 October 2026) say Classic McEliece should no longer be used in new developments, after
structural attacks such as the heuristic key recoveries of
[ePrint 2026/1630](https://eprint.iacr.org/2026/1630) and [2026/1984](https://eprint.iacr.org/2026/1984).
None is practical, but the "lattices" rows of the table above assume Classic McEliece holds, which
is no longer a safe assumption for keys made today. Existing paranoid objects stay readable and
usable (the format does not change), and the paranoid KEM still holds as long as ML-KEM-1024 or
P-384 holds. The experimental HQC suite has its own id, leaving Paranoid unchanged.

**Experimental HQC (`0x04`).** The `suite-hqc` feature adds HQC-256 to the Max KEM, using
RustCrypto's pinned `hqc-kem` 0.1.0-rc.3 draft implementation. It aims to retain confidentiality
if the lattice and classical components no longer hold, assuming HQC and the combiner remain
secure. This is not a claim that HQC is standardized, independently audited, or a production
replacement for Max. The combiner binds the three shared secrets and hashes of the full raw
public key and ciphertext under its own label. Signatures retain ML-DSA-87 + ECDSA P-384 and
therefore gain no cross-PQ-family protection. Their label and serialized-key fingerprint differ
from Max to prevent cross-suite signature verification. Only explicit opt-in enables reading
HQC objects, and a future incompatible backend or specification must have a new suite id.
Timings for this new suite have not yet been benchmarked.

**What `pqbox-paranoid` was meant for** (prefer `pqbox-max` for new keys):

- long-term archives, backups and secrets that must stay confidential for decades;
- signatures on artifacts that must stay unforgeable for decades;
- only where a 1.3 MB public key, a 34 KB signature, about a second of key generation (several
  seconds in WebAssembly) and close to half a second per signature are acceptable.

For everything else, use `pqbox-max`.

## What is protected

- **Hybrid KEMs:**
  - each suite's shared secret is bound to every component secret;
  - it is also bound to the classical ciphertext and public key, and (in `pqbox-paranoid`) to the
    hashes of both post-quantum ciphertexts.
- **Composite signatures:**
  - verification requires every component signature to verify, and every component is always
    evaluated;
  - the message representative binds the suite label, the domain `pqbox/v1/sig` and the signer's
    public key fingerprint.
  - Ed25519 is verified strictly and ECDSA signatures must be low-`s`, so a valid signature cannot
    be rewritten into its malleable twin. This is not strong unforgeability in general: see
    [What is not protected](#what-is-not-protected).
- **Sealed boxes:**
  - each box uses a fresh KEM encapsulation and a random XChaCha20-Poly1305 nonce;
  - the HKDF info binds the header (suite), the KEM ciphertext and the recipient key fingerprint;
  - the header is authenticated as associated data;
  - flipping any bit of a box makes `open` fail (tested for every field of every suite, and
    fuzzed).
- **Downgrade and cross-suite confusion:**
  - every object carries its suite;
  - keys refuse objects of another suite (`SuiteMismatch`);
  - relabeling an object's suite makes it fail to parse;
  - parsers and `open` accept `pqbox-max` only unless the caller allows another suite explicitly
    (`SuitePolicy` in Rust, `allow_suites` in Python, `allowSuites` in JavaScript, `--allow-suite`
    in the CLI), so an attacker who supplies a key or an object cannot move the caller onto the
    `xwing` compat suite (`SuiteNotAllowed`).
- **Untrusted input:**
  - parsers check exact lengths;
  - they reject low-order X25519 points, small-order Ed25519 keys, off-curve or identity P-384
    points, and non-canonical (compressed) P-384 encodings;
  - `pqbox-core` denies `unwrap`, `expect`, `panic` and slice indexing outside tests (clippy);
  - parsers are fuzzed.
- **Secrets in Rust memory:**
  - every secret key type implements `ZeroizeOnDrop`, and its component keys zeroize themselves;
  - serialized secret keys, shared secrets, HKDF output and decrypted plaintexts (`open`,
    `aead::decrypt`) are returned in `Zeroizing` buffers, and so are the temporary copies of
    secret bytes that the core allocates or names;
  - the Python bindings borrow immutable key and message bytes across GIL release and wipe
    the Rust password buffers used by Argon2id. The WebAssembly bindings take secret inputs as
    owned buffers that are wiped before they are freed, and hand secret outputs to JavaScript
    straight from zeroizing buffers. The CLI reads inputs and secret keys into zeroizing
    buffers that it wipes when it grows them.
  - `Debug` output of secret types is redacted (tested);
  - secret comparisons use `subtle`.

## What is not protected

- **Unaudited implementations.** The post-quantum crates have not been independently audited:
  - `ml-kem`, `ml-dsa` and `x-wing` (RustCrypto);
  - `libcrux-ml-kem` (Cryspen), whose formal verification covers panic freedom and functional
    correctness of most of its code but not constant time or its `ind_cpa` and sampling modules
    ([docs/BACKENDS.md](docs/BACKENDS.md));
  - `slh-dsa` (RustCrypto);
  - `hqc-kem` (RustCrypto, pinned release candidate);
  - `classic-mceliece-rust`, a community crate.

  pqbox has not been audited either. A bug in any of them can void the guarantees above. Hybrids
  limit the damage for KEMs and signatures, because one broken component is not enough, but they
  do not fix a broken implementation of the combiner or the framing.
- **Custom combiners.** The Max, Paranoid and HQC KEM combiners are modeled on X-Wing
  but are not standardized, and none has a security proof of its own. X-Wing's proof relies on
  properties of ML-KEM and X25519 that do not carry over verbatim to P-384 or Classic McEliece.
  That is why the paranoid combiner also hashes both post-quantum ciphertexts. Only the `xwing`
  suite uses an IETF-specified combiner. The Max combiner hashes the same values in the same order
  as the C2PRI combiner of `MLKEM1024-P384` in the CFRG drafts
  ([draft-irtf-cfrg-hybrid-kems-12](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-hybrid-kems-12),
  sections 5.5 and 6, and
  [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04),
  section 4.3), with SHA3-256 and a label of its own, so the analysis given there covers the same
  construction. The label and the key derivation differ, so the two do not interoperate.
- **Composite signature deviations.** Signatures follow the IETF composite ML-DSA draft's message
  representative, but deviate from it:
  - pqbox's own encodings, and a fixed-length ECDSA `r‖s` instead of DER;
  - a key fingerprint bound in the context;
  - distinct pqbox-only labels for Paranoid and HQC.

  They do not interoperate with X.509 composite implementations.
- **Signature uniqueness.** A second valid signature of a message that was already signed is not
  ruled out ([RFC 10073, section 9.2.2](https://www.rfc-editor.org/rfc/rfc10073.html#section-9.2.2)):
  whoever breaks one component can replace it alone (a quantum computer, the classical one), and
  two `pqbox-paranoid` signatures of one message can be recombined into a third, since ML-DSA and
  SLH-DSA are both randomized. Never use a signature as an identifier to deduplicate or to detect
  replays: put an identifier or a counter in the signed message.
- **Key commitment.** XChaCha20-Poly1305 and AES-256-GCM are not key-committing: someone who knows
  two keys can make one ciphertext that both open, to different plaintexts. A successful `decrypt`
  proves that the author knew the key, not that no other key opens the same bytes. Do not answer
  "did it decrypt?" to strangers who submit ciphertexts for a password-derived key: they can test
  several passwords per attempt.
- **No sender authentication in sealed boxes.** Anyone with the recipient's public key can seal.
- **Side channels.**
  - pqbox relies on the constant-time claims of the underlying crates, which have not been
    verified for this build.
  - Classic McEliece key generation and SLH-DSA signing are slow and their timing has not been
    analyzed.
  - Nothing is guaranteed about cache, power or electromagnetic leakage, or against fault
    injection (clock or voltage glitches, overclocking, lasers): an attacker with physical access
    to the device can recover keys this way (see
    [Implementation attacks on ML-KEM and ML-DSA](#implementation-attacks-on-ml-kem-and-ml-dsa-2026)).
- **Copies in stack memory.** Zeroizing buffers are wiped, but the compiler and the underlying
  crates also move secrets through the stack and registers, where nothing wipes them. Searching the
  WebAssembly memory of pqbox 1.4.1 after each call found, on the stack, shared secrets, HKDF and
  Argon2id outputs and, after key generation, the ML-DSA signing seed (all four suites). That seed
  was not there after signing. Native builds have not been searched: expect the same. Argon2's
  working memory is freed without being wiped too.
- **JavaScript and WebAssembly.**
  - Secrets cross into JavaScript as `Uint8Array`s, and JavaScript memory cannot be reliably
    wiped: the garbage collector may copy buffers and keep them until reclaimed.
  - The WebAssembly linear memory is not zeroized when it is released, and it never shrinks: the
    stack copies above stay there until later calls overwrite them, and a page keeps the memory of
    its most expensive Argon2id call (up to 256 MiB) until it is closed. Run Argon2id in a worker
    that is terminated afterwards to give both back.
  - Constant-time behavior is **not** guaranteed under a JavaScript JIT or WebAssembly engine,
    which may compile code into branches or table lookups the Rust source does not have.
- **Python.** `bytes` objects are immutable and cannot be wiped; secret keys and plaintexts
  returned to Python stay in memory until garbage-collected.
- **Randomness.** pqbox uses the operating system CSPRNG (`getrandom`; `crypto.getRandomValues` in
  JavaScript). A broken or predictable system RNG breaks every scheme.
- **Key management.** Storing, distributing and revoking keys, and authenticating public keys, is
  up to the application. The CLI writes secret keys and decrypted plaintext (`open -o`) with mode 0600: each goes to a
  new temporary file in the target directory, created with mode 0600, flushed to disk and then
  renamed over the target, so it never exists with wider permissions, even when it replaces a
  world-readable file. It refuses an output that is one of the files it reads, and `keygen --force`
  keeps the old pair if it cannot write the new one. The rest is up to you.
- **AES-256-GCM nonces.** `encrypt` draws a random 96-bit nonce for AES-256-GCM: past about 2^32
  messages under one key, the chance of a nonce collision (which leaks the XOR of two plaintexts
  and the authentication key) exceeds NIST's 2^-32 bound. Rotate AES-GCM keys before that, or use
  XChaCha20-Poly1305 (the default, 192-bit nonce).
- **Metadata.** Object sizes reveal the suite and roughly the plaintext length; pqbox does no
  padding.
- **Keys derived from passwords** (`password::derive_key`) are only as strong as the password
  and the costs: anyone holding the data and its stored salt can mount an offline guessing attack
  at the chosen Argon2id cost. Use the default costs (64 MiB, 3 passes) or higher; costs read
  back from stored data are held to the same limits as verification unless the caller raises
  them. The salt prevents precomputation, not guessing, and must be unique per password and
  purpose; Argon2id takes no context here, so purposes are separated by salts or by HKDF labels.
- **Password hashing** slows down brute force but does not save weak passwords. Verifying a PHC
  string from an untrusted source costs at most 256 MiB and about a second of CPU with the
  default limits (more if the caller raises them); rate-limit verification attempts.
