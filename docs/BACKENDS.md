# Backends: RustCrypto, libcrux and AWS-LC

pqbox took ML-KEM, ML-DSA and P-384 from RustCrypto (`ml-kem`, `ml-dsa`, `p384`). This page
measures them against the two other serious Rust options, Cryspen's
[libcrux](https://github.com/cryspen/libcrux) and AWS's
[aws-lc-rs](https://github.com/aws/aws-lc-rs) (AWS-LC behind a Rust API), and compares what is
known about each one's assurance. Following its recommendation, ML-KEM-1024 (`pqbox-max`,
`pqbox-paranoid`) moved to `libcrux-ml-kem` in pqbox 1.1.0; see
[Migration: ML-KEM-1024 on libcrux](#migration-ml-kem-1024-on-libcrux). ML-DSA and P-384 stay on
RustCrypto.

The benchmarks live in [`bench/compare`](../bench/compare), an unpublished workspace member (it is
in no release, and `deny.toml` leaves it out of `cargo deny`):

```sh
cargo bench -p pqbox-bench-compare
```

## Measurements

Machine: Apple M5 laptop (arm64, 16 GB), macOS 27.2.1, rustc 1.99.0, release profile (`lto`,
`codegen-units = 1`), criterion 0.8.2, measured 2026-12-03. Medians of criterion's samples; each
operation draws its randomness from the operating system, as in real use. Signatures are over a
1 KiB message with an empty context, hedged (randomized).

Versions: `ml-kem` 0.3.3, `ml-dsa` 0.1.1, `p384` 0.14.0 (pqbox's pins when measured; the
workspace has since moved to the `ml-kem` 0.3.4 and `ml-dsa` 0.1.2 patch releases); `libcrux-ml-kem` 0.0.12,
`libcrux-ml-dsa` 0.0.12; `aws-lc-rs` 1.19.0 with `aws-lc-sys` 0.47.0 (AWS-LC 5.12.0, the default,
non-FIPS build).

| Operation | RustCrypto | libcrux | aws-lc-rs |
|---|---:|---:|---:|
| ML-KEM-768 keygen | 30.1 µs | 11.1 µs | **7.1 µs** |
| ML-KEM-768 encapsulate | 30.5 µs | 9.2 µs | **7.8 µs** |
| ML-KEM-768 decapsulate | 36.7 µs | 9.0 µs | **7.7 µs** |
| ML-KEM-1024 keygen | 42.7 µs | 16.5 µs | **9.9 µs** |
| ML-KEM-1024 encapsulate | 41.9 µs | 13.1 µs | **10.7 µs** |
| ML-KEM-1024 decapsulate | 54.8 µs | 12.7 µs | **10.6 µs** |
| ML-DSA-65 keygen | 158.0 µs | 44.2 µs | **28.3 µs** |
| ML-DSA-65 sign | 359.0 µs | 150.4 µs | **78.6 µs** |
| ML-DSA-65 verify | 43.2 µs | 40.5 µs | **26.6 µs** |
| ML-DSA-87 keygen | 246.3 µs | 46.5 µs | **36.1 µs** |
| ML-DSA-87 sign | 563.6 µs | 145.7 µs | **82.3 µs** |
| ML-DSA-87 verify | 62.0 µs | 47.3 µs | **32.2 µs** |
| P-384 ECDH (key generation + shared secret) | 574.6 µs | n/a | **104.0 µs** |
| P-384 ECDSA-SHA-384 sign | 305.0 µs | n/a | **45.0 µs** |
| P-384 ECDSA-SHA-384 verify | 338.5 µs | n/a | **103.9 µs** |

Notes on the numbers:

- libcrux was built with its NEON backend (`simd128`). Built without it, so that only its portable
  code runs, its ML-KEM timings were the same within noise (ML-KEM-1024: 15.4, 12.1 and 12.7 µs).
  libcrux ML-DSA has no NEON backend, so it ran its portable code either way. On x86_64 the bench
  enables AVX2 (`simd256`).
- Signing time varies with ML-DSA's rejection loop, which is why ML-DSA-87 signing can come out no
  slower than ML-DSA-65 in one run.
- libcrux has no P-384.
- **What matters for pqbox:** a `pqbox-max` encapsulation took about 615 µs before the move to
  libcrux, and the P-384 ECDH half is about 575 µs of it. Moving ML-KEM to the fastest backend would save about
  30 µs. Moving P-384 to AWS-LC would save about 470 µs. The same holds for signing: ECDSA P-384
  (305 µs) and ML-DSA-87 (564 µs) are the two big costs.

## Assurance

Every link below was opened on 2026-12-03 and returned HTTP 200.

| | RustCrypto (`ml-kem`, `ml-dsa`, `p384`) | libcrux (`libcrux-ml-kem`, `libcrux-ml-dsa`) | AWS-LC (`aws-lc-rs`) |
|---|---|---|---|
| **Formal verification** | None | ML-KEM: partial (hax to F*). ML-DSA: arithmetic layers only. See below | ML-KEM and ML-DSA from mlkem-native / mldsa-native: CBMC for the C, HOL Light for the assembly. P-384 assembly from s2n-bignum (HOL Light) |
| **FIPS 140-3** | No | No | Only with the `fips` feature. AWS-LC 4 (certificates #5595, #5596) covers ML-KEM and ML-DSA |
| **Public third-party audit** | None (the READMEs say so) | None found | None found |
| **Implementation** | Pure Rust | Rust with SIMD intrinsics (some `unsafe`); C extractions exist for other projects | C and assembly behind FFI (`aws-lc-sys`) |
| **wasm32-unknown-unknown** | Yes (pqbox's npm package uses it) | Yes (checked in libcrux's CI) | **No** (needs a C toolchain with a libc) |
| **Known users** | pqbox; RustCrypto's `x-wing` crate builds on `ml-kem` | OpenSSH (C extraction), NSS (C extraction), Signal's libsignal (the Rust crate) | rustls's default provider (X25519MLKEM768 first) |
| **License** | `Apache-2.0 OR MIT` | `Apache-2.0` | `ISC AND (Apache-2.0 OR ISC)`; `aws-lc-sys` adds MIT, BSD-3-Clause and MIT-0 terms, and the FIPS build `OpenSSL` |
| **Randomness, dependencies** | `rand_core`; `getrandom` is optional in `ml-kem`, on by default in `ml-dsa` and `p384` (pqbox turns default features off) | Takes randomness as byte arrays; `rand` is an optional default feature that pulls no `getrandom` | AWS-LC's own DRBG; no Rust RNG crate |
| **Build** | cargo only | cargo only | A C compiler (non-FIPS); CMake and Go for the FIPS build |

### Formal verification

**libcrux ML-KEM.** The proofs use [hax](https://github.com/cryspen/hax) to translate the Rust to
F*. The README and the
[verification status](https://github.com/cryspen/libcrux/blob/libcrux-ml-kem-v0.0.12/libcrux-ml-kem/proofs/verification_status.md)
list, per module, "panic-free" (no panics, in-bounds accesses, no overflow) and "correct" (math
and range properties, or agreement with the F* specification of FIPS 203).

- Covered: the generic high-level code (`ind_cca`, `mlkem*`, `hash_functions`), and the portable
  and AVX2 arithmetic, NTT and serialization.
- Not covered: `ind_cpa` (0 of 21 functions), `sampling` (0 of 5), and all NEON code. The
  [Makefile](https://github.com/cryspen/libcrux/blob/libcrux-ml-kem-v0.0.12/libcrux-ml-kem/proofs/fstar/extraction/Makefile)
  admits them.
- Constant time is **not** proved. The
  [repository README](https://github.com/cryspen/libcrux/blob/libcrux-ml-kem-v0.0.12/Readme.md)
  says the executables are not verified to be side-channel resistant; secret independence is
  checked by a type discipline (`check-secret-independence`), which is opt-in.
- No Lean proofs are in the repository for ML-KEM or ML-DSA.
- Memory safety comes from Rust, not from the proofs.

**libcrux ML-DSA.** Only the SIMD-layer arithmetic, NTT and encoding (portable and AVX2), plus a
few core modules, are verified. Key generation, signing and verification are admitted
([README](https://github.com/cryspen/libcrux/blob/libcrux-ml-dsa-v0.0.12/libcrux-ml-dsa/README.md)).
Four RustSec advisories hit its unverified code in 2026, all fixed before 0.0.12:
[2026-0076](https://rustsec.org/advisories/RUSTSEC-2026-0076.html),
[2026-0077](https://rustsec.org/advisories/RUSTSEC-2026-0077.html),
[2026-0125](https://rustsec.org/advisories/RUSTSEC-2026-0125.html) and
[2026-0126](https://rustsec.org/advisories/RUSTSEC-2026-0126.html).

**AWS-LC.** ML-KEM comes from
[mlkem-native v2.0.0](https://github.com/pq-code-package/mlkem-native/blob/v2.0.0/README.md)
([import record](https://github.com/aws/aws-lc/blob/v5.12.0/crypto/fipsmodule/ml_kem/META.yml)).

- ML-KEM: all of its C is checked with CBMC (memory and type safety). Its AArch64 and x86_64
  assembly is proved in HOL Light for functional correctness, memory safety and constant time.
  The [backend header](https://github.com/aws/aws-lc/blob/v5.12.0/crypto/fipsmodule/ml_kem/mlkem_native_backend.h)
  shows AWS-LC uses that assembly on Linux and Apple.
- ML-DSA comes from
  [mldsa-native v2.0.0](https://github.com/pq-code-package/mldsa-native/blob/v2.0.0/README.md),
  with the same method. Two constant-time exceptions are documented: `rej_uniform` is variable-time
  on public data, and the `rej_uniform_eta` property is not yet proved
  ([AWS-LC notes](https://github.com/aws/aws-lc/blob/v5.12.0/crypto/fipsmodule/ml_dsa/README.md)).
- P-384 assembly comes from s2n-bignum, proved in HOL Light
  ([AWS-LC README](https://github.com/aws/aws-lc/blob/v5.12.0/README.md)).

**RustCrypto.** No formal verification. The
[`ml-kem`](https://github.com/RustCrypto/KEMs/blob/ml-kem/v0.3.4/ml-kem/README.md),
[`ml-dsa`](https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.2/ml-dsa/README.md) and
[`p384`](https://github.com/RustCrypto/elliptic-curves/blob/p384/v0.14.0/p384/README.md) READMEs
state they have never been independently audited. `ml-dsa` had a timing side channel,
[RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html), fixed in 0.1.0-rc.3,
before the version pqbox pins.

### FIPS 140-3

- AWS-LC 4 is validated with ML-KEM and ML-DSA inside the boundary, certificates
  [#5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595)
  and [#5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596).
  AWS-LC 3 ([#5298](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298))
  covers ML-KEM only.
- Only the `fips` feature of aws-lc-rs (`aws-lc-fips-sys`) builds that module, in approved mode.
  The default build, measured here, is not validated
  ([aws-lc-rs README](https://github.com/aws/aws-lc-rs/blob/v1.19.0/aws-lc-rs/README.md)).
  aws-lc-rs 1.19.0 binds AWS-LC FIPS 4.2.0, while the certificate names 4.0.0: check which
  version your compliance needs.
- WebAssembly builds cannot be FIPS-validated
  ([AWS-LC README](https://github.com/aws/aws-lc/blob/v5.12.0/README.md)).

### WebAssembly

pqbox ships one npm package built for `wasm32-unknown-unknown`, so every backend it uses must
build for that target.

- RustCrypto does, as pqbox's own CI shows.
- libcrux does: its CI has a
  [wasm and no_std job](https://github.com/cryspen/libcrux/blob/libcrux-ml-kem-v0.0.12/.github/workflows/wasm-and-no-std-checks.yml).
- aws-lc-rs does not: `wasm32-unknown-unknown` is not in its
  [platform support](https://aws.github.io/aws-lc-rs/platform_support.html), and the C build fails
  without a libc. Adopting it would mean two backends, one for native builds and one for the npm
  package, each tested on its own.

### Known users

- OpenSSH ships a C extraction of libcrux's ML-KEM-768
  ([`libcrux_mlkem768_sha3.h`](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/libcrux_mlkem768_sha3.h)).
  Its `mlkem768x25519-sha256` key exchange is the default since
  [OpenSSH 10.0](https://www.openssh.com/txt/release-10.0).
- NSS vendors the portable libcrux C extraction
  ([NSS 3.134](https://github.com/nss-dev/nss/blob/NSS_3_134_RTM/lib/freebl/libcrux/README.md)).
- Signal's libsignal depends on the `libcrux-ml-kem` crate
  ([Cargo.toml](https://github.com/signalapp/libsignal/blob/v0.108.8/rust/protocol/Cargo.toml)).
- rustls defaults to the aws-lc-rs provider and prefers X25519MLKEM768
  ([rustls 0.23.47](https://github.com/rustls/rustls/blob/v/0.23.47/rustls/Cargo.toml)).
- OpenSSH and NSS use C code generated from libcrux, not the Rust crate that pqbox would depend on.
  Whether a given Firefox release ships that NSS version was not checked.

## Migration: ML-KEM-1024 on libcrux

Since pqbox 1.1.0, ML-KEM-1024 comes from [`libcrux-ml-kem`](https://crates.io/crates/libcrux-ml-kem)
0.0.12, pinned with `=`, with default features off and only `mlkem1024` on.

- **Portable code only.** pqbox calls `libcrux_ml_kem::mlkem1024::portable` directly, so it runs
  the verified portable code whatever features a build enables (bench/compare turns on
  `simd128`/`simd256` in workspace test builds). This build also compiles for
  `wasm32-unknown-unknown`, which the npm package needs, and pulls in no `getrandom`.
- **X-Wing stays on RustCrypto `ml-kem`.** The `x-wing` 0.1.1 crate is built on `ml-kem` and has no
  pluggable backend, so the ML-KEM-768 inside the `xwing` suite is unchanged.
- **Same bytes.** The stored ML-KEM secret is still the 64-byte FIPS 203 seed `d ‖ z`; pqbox expands
  it with `generate_key_pair(seed)` and keeps libcrux's expanded key in a wrapper that zeroizes it
  on drop (libcrux's key types do not). Encapsulation draws the 32-byte `m` from the caller's RNG
  in one call, as `ml-kem` did. The frozen `tests/vectors/pqbox` KATs, the IETF LAMPS ML-KEM-1024
  example, the Wycheproof encapsulation vectors (through pqbox's own key parser, including the
  FIPS 203 modulus check) and the Wycheproof key generation and decapsulation vectors (run against
  libcrux directly as well) all pass unchanged: keys, ciphertexts and shared secrets are
  byte-identical, and the wire format did not change.

Timings on the machine above (`cargo bench -p pqbox`, medians, 2026-12-03), with RustCrypto
`ml-kem` 0.3.4 before and portable `libcrux-ml-kem` 0.0.12 after:

| `pqbox-max` | Before | After |
|---|---:|---:|
| KEM keygen | 336.6 µs | 311.5 µs |
| Encapsulate | 615.0 µs | 607.0 µs |
| Decapsulate | 622.8 µs | 642.4 µs |
| Seal 1 KiB | 630.8 µs | 595.5 µs |
| Open 1 KiB | 660.5 µs | 601.3 µs |

The ML-KEM-1024 share of these operations is 40 to 55 µs with `ml-kem` and 12 to 16 µs with portable
libcrux (see Measurements); the rest is P-384, so the gain is small and within the run-to-run noise
of the laptop (the after runs were taken on a busier machine, and decapsulation came out slower in
one of them). The `xwing` suite did not change (keygen 51.0 µs before, 53.6 µs after). The reason
for the move is assurance, not speed.

## Recommendation

pqbox ranks safety first, then performance, and must keep building for WebAssembly.

- **ML-KEM: move to `libcrux-ml-kem`, built without `simd128`.** Done for ML-KEM-1024 in pqbox
  1.1.0, without a breaking release, since the bytes do not change (see the migration section).
  - It is the only wasm-capable backend with machine-checked proofs: panic freedom and
    correctness of the high-level code, and of the portable and AVX2 arithmetic.
  - The same code is deployed in OpenSSH, NSS and Signal.
  - It is 2.6 to 4.3 times faster than `ml-kem` here.
  - Building without `simd128` keeps aarch64 on the verified portable code; that cost nothing
    measurable on this machine.
  - The gaps (`ind_cpa`, sampling, no constant-time proof) mean it does not replace the KATs,
    Wycheproof vectors and fuzzing pqbox already runs: keep them.
  - For native-only builds that need FIPS 140-3, `aws-lc-rs` with `fips` has the strongest
    assurance. It cannot serve the npm package.
- **ML-DSA: stay on RustCrypto `ml-dsa`; watch `libcrux-ml-dsa`.**
  - libcrux leaves key generation, signing and verification unproved, and four advisories hit
    that code this year. Its speed (2.4 to 3.9 times faster to sign) does not come with a safety gain
    yet.
  - Revisit when its top-level proofs land.
  - AWS-LC's mldsa-native is the best-assured implementation, but it is native only and C.
- **P-384: stay on RustCrypto `p384`.**
  - It is the only wasm-capable option: libcrux has no P-384.
  - AWS-LC's P-384 is better assured (s2n-bignum proofs, FIPS) and 3 to 7 times faster. It is also
    where most of `pqbox-max`'s time goes.
  - It is worth considering only for a native-only build. Even then, it would split pqbox into two
    backends.
- **Across all three:** none of these choices changes pqbox's wire format: the bytes are fixed by
  FIPS 203, FIPS 204 and SEC1, and the frozen KATs in `tests/vectors/pqbox` would catch any
  difference. A backend switch is a dependency change, not a format change.
