# Upstream watch report

Updated 2026-12-10 by `scripts/watch/upstream_watch.py` ([workflow](https://github.com/maxgfr/pqbox/blob/main/.github/workflows/upstream-watch.yml)). The watch runs every day and rewrites this file through an auto-merged pull request whenever the alerts change; alerts marked **new** were not in the previous report.

## Alerts

- **new** cargo audit: `ecdsa` 0.17.0: yanked yanked
- **new** cargo audit: `serde` 1.0.229: yanked yanked
- **new** cargo audit: `serde_core` 1.0.229: yanked yanked
- **new** cargo audit: `serde_derive` 1.0.229: yanked yanked
- **new** cargo deny: yanked detected yanked crate (try `cargo update -p ecdsa`)
- **new** `hqc-kem`: 0.1.0-rc.2 is out (pqbox pins 0.1.0-rc.0).
- **new** `libcrux-ml-kem`: 0.0.13 is out (pqbox pins 0.0.12).
- **new** `ml-dsa`: 0.1.3 is out (pqbox pins 0.1.2).
- **new** HQC: `pqcrypto-hqc` (98,501 recent downloads) overtakes `hqc-kem` (56,893).
- **new** Classic McEliece: `classic-mceliece-rust` (used by pqbox) has had no release since 2025-02-21.

## Advisories

- `cargo audit`: 0 vulnerabilities, 4 warnings.
  - `ecdsa` 0.17.0: yanked yanked
  - `serde` 1.0.229: yanked yanked
  - `serde_core` 1.0.229: yanked yanked
  - `serde_derive` 1.0.229: yanked yanked
- `cargo deny check advisories`: passed, 4 findings.
  - yanked: detected yanked crate (try `cargo update -p ecdsa`)
  - yanked: detected yanked crate (try `cargo update -p serde`)
  - yanked: detected yanked crate (`cargo update -p serde_core` will most likely not work)
  - yanked: detected yanked crate (try `cargo update -p serde_derive`)

## Pinned dependencies of `pqbox`

| Crate | Pinned | Newest stable | Newest pre-release | Last release | Status |
|---|---|---|---|---|---|
| [`aes-gcm`](https://github.com/RustCrypto/AEADs) | 0.11.1 | 0.11.1 | - | 2026-08-21 | up to date |
| [`argon2`](https://github.com/RustCrypto/password-hashes) | 0.6.0 | 0.6.0 | - | 2026-08-27 | up to date |
| [`blake3`](https://github.com/BLAKE3-team/BLAKE3) | 1.8.9 | 1.8.9 | - | 2026-12-01 | up to date |
| [`chacha20poly1305`](https://github.com/RustCrypto/AEADs) | 0.11.0 | 0.11.0 | - | 2026-06-28 | up to date |
| [`classic-mceliece-rust`](https://github.com/Colfenor/classic-mceliece-rust) | 3.1.0 | 3.1.0 | - | 2025-02-21 | up to date |
| [`ed25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek) | 3.0.0 | 3.0.0 | - | 2026-07-06 | up to date |
| [`hkdf`](https://github.com/RustCrypto/KDFs/) | 0.13.0 | 0.13.0 | - | 2026-03-30 | up to date |
| [`hmac`](https://github.com/RustCrypto/MACs) | 0.13.0 | 0.13.0 | - | 2026-03-29 | up to date |
| [`hqc-kem`](https://github.com/RustCrypto/KEMs) | 0.1.0-rc.0 | - | 0.1.0-rc.2 | 2026-12-09 | **newer pre-release: 0.1.0-rc.2** |
| [`libcrux-ml-kem`](https://github.com/celabshq/libcrux) | 0.0.12 | 0.0.13 | - | 2026-12-09 | **newer stable: 0.0.13** |
| [`ml-dsa`](https://github.com/RustCrypto/signatures) | 0.1.2 | 0.1.3 | - | 2026-12-09 | **newer stable: 0.1.3** |
| [`p384`](https://github.com/RustCrypto/elliptic-curves) | 0.14.0 | 0.14.0 | - | 2026-07-06 | up to date |
| [`rand_core`](https://github.com/rust-lang-nursery/rand) | 0.10.1 | 0.10.1 | - | 2026-09-02 | up to date |
| [`sha2`](https://github.com/RustCrypto/hashes) | 0.11.3 | 0.11.3 | - | 2026-11-30 | up to date |
| [`sha3`](https://github.com/RustCrypto/hashes) | 0.12.0 | 0.12.0 | - | 2026-05-15 | up to date |
| [`slh-dsa`](https://github.com/RustCrypto/signatures) | 0.2.0 | 0.2.0 | - | 2026-12-03 | up to date |
| [`subtle`](https://github.com/dalek-cryptography/subtle) | 2.6.1 | 2.6.1 | - | 2024-06-24 | up to date |
| [`x-wing`](https://github.com/RustCrypto/KEMs/tree/master/x-wing) | 0.1.1 | 0.1.1 | - | 2026-10-01 | up to date |
| [`x25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek) | 3.0.0 | 3.0.0 | - | 2026-07-06 | up to date |
| [`zeroize`](https://github.com/RustCrypto/utils) | 1.9.2 | 1.9.2 | - | 2026-11-17 | up to date |

## Alternatives by primitive

Recent downloads are crates.io's count for the last 90 days. Whole libraries (`aws-lc-rs`, `oqs`, `ring`) are listed but not compared.

### ML-KEM

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`libcrux-ml-kem`](https://crates.io/crates/libcrux-ml-kem) | current | 2,808,601 | 0.0.13 | 2026-12-09 | [github.com/celabshq/libcrux](https://github.com/celabshq/libcrux) |
| [`ml-kem`](https://crates.io/crates/ml-kem) | current | 14,909,235 | 0.3.7 | 2026-12-09 | [github.com/RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) |
| [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) | library | 145,681,136 | 1.19.0 | 2026-10-28 | [github.com/aws/aws-lc-rs](https://github.com/aws/aws-lc-rs) |
| [`oqs`](https://crates.io/crates/oqs) | library | 176,906 | 0.11.0 | 2025-05-01 | [github.com/open-quantum-safe/liboqs-rust](https://github.com/open-quantum-safe/liboqs-rust) |

### ML-DSA

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`ml-dsa`](https://crates.io/crates/ml-dsa) | current | 5,566,889 | 0.1.3 | 2026-12-09 | [github.com/RustCrypto/signatures](https://github.com/RustCrypto/signatures) |
| [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) | alternative | 365,707 | 0.0.13 | 2026-12-09 | [github.com/celabshq/libcrux](https://github.com/celabshq/libcrux) |
| [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) | library | 145,681,136 | 1.19.0 | 2026-10-28 | [github.com/aws/aws-lc-rs](https://github.com/aws/aws-lc-rs) |
| [`fips204`](https://crates.io/crates/fips204) | alternative | 1,074,879 | 0.5.0 | 2026-10-23 | [github.com/integritychain/fips204](https://github.com/integritychain/fips204) |

### SLH-DSA

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`slh-dsa`](https://crates.io/crates/slh-dsa) | current | 1,128,061 | 0.2.0 | 2026-12-03 | [github.com/RustCrypto/signatures](https://github.com/RustCrypto/signatures) |
| [`fips205`](https://crates.io/crates/fips205) | alternative | 702,107 | 0.5.0 | 2026-10-23 | [github.com/integritychain/fips205](https://github.com/integritychain/fips205) |

### X-Wing

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`x-wing`](https://crates.io/crates/x-wing) | current | 2,548,411 | 0.1.1 | 2026-10-01 | [github.com/RustCrypto/KEMs/tree/master/x-wing](https://github.com/RustCrypto/KEMs/tree/master/x-wing) |

### HQC

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`hqc-kem`](https://crates.io/crates/hqc-kem) | current | 56,893 | 0.1.0-rc.2 | 2026-12-09 | [github.com/RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) |
| [`backbone-hqc`](https://crates.io/crates/backbone-hqc) | alternative | 801 | 0.2.0 | 2026-08-12 | [github.com/backbone-hq/pqcrypto-rust](https://github.com/backbone-hq/pqcrypto-rust) |
| [`hqc-rs`](https://crates.io/crates/hqc-rs) | alternative | 4 | 0.1.0 | 2025-04-02 | - |
| [`hqckem-ref`](https://crates.io/crates/hqckem-ref) | alternative | 368 | 0.0.2 | 2026-09-02 | [github.com/kriskwiatkowski/hqckem-ref](https://github.com/kriskwiatkowski/hqckem-ref) |
| [`hqcr`](https://crates.io/crates/hqcr) | alternative | 49 | 0.3.0 | 2026-06-23 | - |
| [`lib-q-hqc`](https://crates.io/crates/lib-q-hqc) | alternative | 203 | 0.0.12 | 2026-11-06 | [github.com/Enkom-Tech/libQ](https://github.com/Enkom-Tech/libQ) |
| [`lib-q-hqc-traits`](https://crates.io/crates/lib-q-hqc-traits) | alternative | 31 | 0.0.12 | 2026-11-06 | [github.com/Enkom-Tech/libQ](https://github.com/Enkom-Tech/libQ) |
| [`oqs-native-hqc`](https://crates.io/crates/oqs-native-hqc) | alternative | 65 | 0.16.0 | 2026-11-10 | [github.com/DeveloperBeau/liboqs-rust](https://github.com/DeveloperBeau/liboqs-rust) |
| [`pqcrypto-hqc`](https://crates.io/crates/pqcrypto-hqc) | alternative (overtakes the current crate) | 98,501 | 0.2.2 | 2025-08-05 | [github.com/rustpq/pqcrypto/](https://github.com/rustpq/pqcrypto/) |
| [`pqcrypto-hqc-wasi`](https://crates.io/crates/pqcrypto-hqc-wasi) | alternative | 4 | - | ? | [github.com/john-sharratt/pqcrypto-wasi](https://github.com/john-sharratt/pqcrypto-wasi) |
| [`tafrah-hqc`](https://crates.io/crates/tafrah-hqc) | alternative | 110 | 0.2.1 | 2026-07-06 | [github.com/perkamindo/tafrah](https://github.com/perkamindo/tafrah) |

### Classic McEliece

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`classic-mceliece-rust`](https://crates.io/crates/classic-mceliece-rust) | current (no release in 12 months) | 50,816 | 3.1.0 | 2025-02-21 | [github.com/Colfenor/classic-mceliece-rust](https://github.com/Colfenor/classic-mceliece-rust) |

### FrodoKEM

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`frodo-kem`](https://crates.io/crates/frodo-kem) | alternative | 7,329 | 0.1.0 | 2026-04-28 | [github.com/RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) |

### P-384

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`p384`](https://crates.io/crates/p384) | current | 53,934,067 | 0.14.0 | 2026-07-06 | [github.com/RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) |
| [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) | library | 145,681,136 | 1.19.0 | 2026-10-28 | [github.com/aws/aws-lc-rs](https://github.com/aws/aws-lc-rs) |

### AEAD (XChaCha20-Poly1305, AES-256-GCM)

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) | current | 54,900,669 | 0.11.0 | 2026-06-28 | [github.com/RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) |
| [`aes-gcm`](https://crates.io/crates/aes-gcm) | current | 95,656,761 | 0.11.1 | 2026-08-21 | [github.com/RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) |
| [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) | library | 145,681,136 | 1.19.0 | 2026-10-28 | [github.com/aws/aws-lc-rs](https://github.com/aws/aws-lc-rs) |
| [`ring`](https://crates.io/crates/ring) | library | 278,689,788 | 0.17.14 | 2025-03-11 | [github.com/briansmith/ring](https://github.com/briansmith/ring) |
| [`libcrux-chacha20poly1305`](https://crates.io/crates/libcrux-chacha20poly1305) | alternative | 2,213,555 | 0.0.12 | 2026-12-09 | [github.com/celabshq/libcrux](https://github.com/celabshq/libcrux) |

### Argon2

| Crate | Role | Recent downloads | Newest | Last release | Repository |
|---|---|---:|---|---|---|
| [`argon2`](https://crates.io/crates/argon2) | current | 38,721,613 | 0.6.0 | 2026-08-27 | [github.com/RustCrypto/password-hashes](https://github.com/RustCrypto/password-hashes) |
| [`rust-argon2`](https://crates.io/crates/rust-argon2) | alternative | 4,267,735 | 3.0.0 | 2025-07-17 | [github.com/sru-systems/rust-argon2](https://github.com/sru-systems/rust-argon2) |

<!-- upstream-watch-state: {"alerts": ["audit:yanked:ecdsa:0.17.0", "audit:yanked:serde:1.0.229", "audit:yanked:serde_core:1.0.229", "audit:yanked:serde_derive:1.0.229", "deny:yanked", "overtake:HQC:pqcrypto-hqc", "stale:classic-mceliece-rust", "update:hqc-kem:0.1.0-rc.2", "update:libcrux-ml-kem:0.0.13", "update:ml-dsa:0.1.3"], "hqc": ["backbone-hqc", "hqc-kem", "hqc-rs", "hqckem-ref", "hqcr", "lib-q-hqc", "lib-q-hqc-traits", "oqs-native-hqc", "pqcrypto-hqc", "pqcrypto-hqc-wasi", "tafrah-hqc"]} -->
