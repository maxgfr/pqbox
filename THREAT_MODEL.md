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

| Break of… | `xwing` (compat) | `pqbox-max` (default) | `pqbox-paranoid` |
|---|---|---|---|
| 256-bit elliptic curves (X25519, Ed25519, P-256) | yes (rests on ML-KEM-768 / ML-DSA-65) | yes (P-384 + ML-KEM-1024 / ML-DSA-87) | yes |
| All elliptic curves, including P-384 (e.g. a quantum computer) | yes (rests on ML-KEM-768 / ML-DSA-65) | yes (rests on ML-KEM-1024 / ML-DSA-87) | yes |
| Module lattices (ML-KEM, ML-DSA) | no (falls back to X25519 / Ed25519 only) | no (falls back to P-384 only) | yes (Classic McEliece, SLH-DSA, P-384) |
| Lattices **and** elliptic curves together | no | no | yes (Classic McEliece, SLH-DSA) |
| SHA-3 / SHAKE (all combiners use SHA3-256) | no | no | no |

About the NSA advisory of December 2, 2026 (PP-26-4956):

- It advises an immediate move to post-quantum cryptography.
- It keeps P-384 and RSA-3072 as interim classical choices.
- It lists elliptic curves other than P-384/P-521, and EdDSA, among the algorithms to inventory and
  replace.

The advisory does not say that 256-bit curves are broken. Some cryptographers infer a classical
weakness from it, but no attack has been published. pqbox therefore:

- uses P-384 as the classical half of its default and paranoid suites;
- keeps X25519/Ed25519 only in the `xwing` compat suite, whose security rests on ML-KEM-768 and
  ML-DSA-65.

## Sizes and timings by suite

Sizes are serialized objects, header included. Timings are criterion medians from
`cargo bench -p pqbox` on one laptop (Apple M5, rustc 1.99.0, release build); see the README for details.

| Suite | KEM public key | KEM secret key | KEM ciphertext | Sealed-box overhead | Signing public key | Signing secret key | Signature |
|---|---:|---:|---:|---:|---:|---:|---:|
| `xwing` | 1,222 B | 38 B | 1,126 B | 1,166 B | 1,990 B | 70 B | 3,379 B |
| `pqbox-max` | 1,671 B | 118 B | 1,671 B | 1,711 B | 2,695 B | 86 B | 4,729 B |
| `pqbox-paranoid` | 1,359,495 B | 1,372,094 B | 1,879 B | 1,919 B | 2,759 B | 214 B | 34,521 B |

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
P-384 holds. A replacement (HQC or FrodoKEM) would need a new suite id.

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
  - they are strongly unforgeable (non-malleable): Ed25519 is verified strictly and ECDSA
    signatures must be low-`s`, so a valid signature cannot be turned into another valid
    signature of the same message (which matters to anyone who uses signatures as identifiers,
    for example to deduplicate or to detect replays).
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
    `aead::decrypt`) are returned in `Zeroizing` buffers, and every temporary copy of secret
    bytes inside the core is zeroizing too;
  - the Python bindings wipe the copies of secret keys, passwords and plaintexts they make to
    release the GIL; the WebAssembly bindings take secret inputs as owned buffers that are wiped
    before they are freed, and hand secret outputs to JavaScript straight from zeroizing buffers,
    so no plain copy stays in linear memory; the CLI reads inputs and secret keys into zeroizing
    buffers that it wipes when it grows them;
  - `Debug` output of secret types is redacted (tested);
  - secret comparisons use `subtle`.

## What is not protected

- **Unaudited implementations.** The post-quantum crates have not been independently audited:
  - `ml-kem`, `ml-dsa` and `x-wing` (RustCrypto);
  - `libcrux-ml-kem` (Cryspen), whose formal verification covers panic freedom and functional
    correctness of most of its code but not constant time or its `ind_cpa` and sampling modules
    ([docs/BACKENDS.md](docs/BACKENDS.md));
  - `slh-dsa` (RustCrypto);
  - `classic-mceliece-rust`, a community crate.

  pqbox has not been audited either. A bug in any of them can void the guarantees above. Hybrids
  limit the damage for KEMs and signatures, because one broken component is not enough, but they
  do not fix a broken implementation of the combiner or the framing.
- **Custom combiners.** The `pqbox-max` and `pqbox-paranoid` KEM combiners are modeled on X-Wing
  but are not standardized and have no published security proof. X-Wing's proof relies on
  properties of ML-KEM and X25519 that do not carry over verbatim to P-384 or Classic McEliece.
  That is why the paranoid combiner also hashes both post-quantum ciphertexts. Only the `xwing`
  suite uses an IETF-specified combiner.
- **Composite signature deviations.** Signatures follow the IETF composite ML-DSA draft's message
  representative, but deviate from it:
  - pqbox's own encodings, and a fixed-length ECDSA `r‖s` instead of DER;
  - a key fingerprint bound in the context;
  - a pqbox-only label for `pqbox-paranoid`.

  They do not interoperate with X.509 composite implementations.
- **No sender authentication in sealed boxes.** Anyone with the recipient's public key can seal.
- **Side channels.**
  - pqbox relies on the constant-time claims of the underlying crates, which have not been
    verified for this build.
  - Classic McEliece key generation and SLH-DSA signing are slow and their timing has not been
    analyzed.
  - Nothing is guaranteed about cache, power or electromagnetic leakage.
- **JavaScript and WebAssembly.**
  - Secrets cross into JavaScript as `Uint8Array`s, and JavaScript memory cannot be reliably
    wiped: the garbage collector may copy buffers and keep them until reclaimed.
  - The WebAssembly linear memory is not zeroized when it is released.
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
  world-readable file. The rest is up to you.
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
