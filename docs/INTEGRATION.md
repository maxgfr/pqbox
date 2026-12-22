# Integrating pqbox

This is the one way every application uses pqbox. Two apps that follow it encrypt, sign, derive
and store keys the same way, so a reviewer who knows one knows them all. Deviations are allowed
only where a protocol imposes its own cryptography (see
[What stays outside pqbox](#what-stays-outside-pqbox)), and each one is written down.

The rules apply to the Rust crate, the Python package and the npm package alike. The function
names differ by language; the table below maps them.

For portfolio-wide migration and the pinned consumer lockfile gate, see
[`PORTFOLIO.md`](PORTFOLIO.md).

- [Decision table](#decision-table)
- [Shared conventions](#shared-conventions): labels, the context encoding, format versions
- [Encrypting for a person, device or party](#encrypting-for-a-person-device-or-party)
- [Encrypting local data at rest](#encrypting-local-data-at-rest)
- [Password-protected data](#password-protected-data)
- [Storing password verifiers](#storing-password-verifiers)
- [Signatures](#signatures)
- [Hashes, MACs and key derivation](#hashes-macs-and-key-derivation)
- [Keys: storage, memory and logs](#keys-storage-memory-and-logs)
- [Constant-time comparisons](#constant-time-comparisons)
- [What stays outside pqbox](#what-stays-outside-pqbox)
- [Dependency policy](#dependency-policy)
- [Audit checklist](#audit-checklist)

## Decision table

| You need to… | Use | Rust (`pqbox::…`) | Python (`pqbox.…`) | JavaScript (`pqbox`) |
|---|---|---|---|---|
| Encrypt for someone else's key | Sealed box, `pqbox-max` | `kem::SecretKey::generate`, `seal`, `open` | `kem_keygen`, `seal`, `open` | `kemKeygen`, `seal`, `open` |
| Encrypt your own data with a random key | AEAD, XChaCha20-Poly1305 | `aead::generate_key`, `aead::encrypt`, `aead::decrypt` | `generate_key`, `encrypt`, `decrypt` | `generateKey`, `encrypt`, `decrypt` |
| Encrypt with a password | Argon2id key derivation, then AEAD | `password::generate_salt`, `password::derive_key` | `password_generate_salt`, `password_derive_key` | `passwordGenerateSalt`, `passwordDeriveKey` |
| Check a login password | Argon2id PHC string | `password::hash_password`, `password::verify_password` | `password_hash`, `password_verify` | `passwordHash`, `passwordVerify` |
| Prove who wrote something | Composite signature, `pqbox-max` | `sign::SecretKey::generate`, `sign`, `verify` | `sign_keygen`, `sign`, `verify` | `signKeygen`, `sign`, `verify` |
| Derive several keys from one | HKDF-SHA-256 | `kdf::hkdf_sha256` | `hkdf_sha256` | `hkdfSha256` |
| Authenticate with a shared key | HMAC-SHA-256 | `kdf::hmac_sha256`, `kdf::hmac_sha256_verify` | `hmac_sha256`, `hmac_sha256_verify` | `hmacSha256`, `hmacSha256Verify` |
| Hash | SHA-256 (BLAKE3 for large content) | `hash::sha256`, `hash::blake3` | `sha256`, `blake3` | `sha256`, `blake3` |

Never assemble a KEM, a KDF and an AEAD by hand: the sealed box already does it, with the
bindings and checks a hand-made combination tends to miss. Never use `kem_encapsulate` /
`kemEncapsulate`, the raw AEAD functions (`aead::encrypt_raw`) or `pqbox::hazmat` in
application code; they exist for protocols and tests.

## Shared conventions

### Labels

Every key derivation, AAD, MAC, hash and signature carries a label of the form

```text
<app>/v<N>/<purpose>
```

- `<app>`: the application's short name, lowercase (`notes`, `vault-sync`);
- `v<N>`: the version of the format the label belongs to, bumped when the format changes;
- `<purpose>`: what the bytes are for (`record`, `backup`, `dek-wrap`, `invite`, `audit-log`).

Labels use `[a-z0-9-]` and `/` only. A label is used for exactly one purpose; two purposes never
share one. Keep every label of an app as a constant in one module, so a reviewer can list them.

### The context encoding

AADs, signed messages, MAC inputs and hash inputs are built with one encoding, `ctx`, so that no
two different inputs ever produce the same bytes:

```text
ctx(label, field_1, …, field_n) = UTF-8(label) ‖ 0x00 ‖ for each field: u32_be(len(field)) ‖ field
```

Copy it as is:

```rust
fn ctx(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + 1 + fields.iter().map(|f| 4 + f.len()).sum::<usize>());
    out.extend_from_slice(label.as_bytes());
    out.push(0);
    for f in fields {
        let len = u32::try_from(f.len()).expect("context field over 4 GiB");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}
```

```python
def ctx(label: str, *fields: bytes) -> bytes:
    out = bytearray(label.encode("ascii"))
    out.append(0)
    for f in fields:
        out += len(f).to_bytes(4, "big")
        out += f
    return bytes(out)
```

```ts
function ctx(label: string, ...fields: Uint8Array[]): Uint8Array {
  const head = new TextEncoder().encode(label);
  const out = new Uint8Array(head.length + 1 + fields.reduce((n, f) => n + 4 + f.length, 0));
  out.set(head, 0);
  let i = head.length + 1; // out[head.length] is the 0x00 separator
  for (const f of fields) {
    new DataView(out.buffer).setUint32(i, f.length); // big-endian
    out.set(f, i + 4);
    i += 4 + f.length;
  }
  return out;
}
```

Test vector: `ctx("demo/v1/record", "id-42")` is the hex
`64656d6f2f76312f7265636f7264000000000569642d3432`.

### Format versions

Every format an app stores or sends starts with a version byte that the app owns, in front of
the pqbox objects (which carry their own `PQB` header and version):

```text
app_blob = app_format_version (1 byte) ‖ app fields ‖ pqbox object(s)
```

- Reading code switches on the version byte and **refuses any version it does not know** with
  an explicit error. It never guesses, never falls back to "the latest", never tries each format
  in turn.
- Every parameter a version implies (labels, Argon2id costs, field order) is written in the
  format's documentation and in code as constants. Changing any of them is a new version.
- pqbox refuses unknown versions of its own objects with `UnsupportedVersion`; let that error
  surface, do not retry.

## Encrypting for a person, device or party

Use a **sealed box to the recipient's `pqbox-max` KEM public key**. It does the KEM, HKDF-SHA-256
and XChaCha20-Poly1305 for you, with a fresh encapsulation for every box.

1. Each recipient generates a `pqbox-max` KEM key pair on their own device (the default suite).
   The secret key never leaves it (see [key storage](#keys-storage-memory-and-logs)).
2. The sender obtains the recipient's public key through a channel the app authenticates
   (signed by a key the sender already trusts, checked in person, pinned at enrolment). Show
   users a fingerprint, `sha256(public_key_bytes)` in hex, when they compare keys.
3. The plaintext is `ctx("<app>/v<N>/<purpose>", body)`. Sealed boxes take no AAD, so the label
   goes inside the plaintext.
4. The recipient opens the box with the default suite policy, then checks the label: with
   `prefix = len(label) + 1 + 4`, it accepts the box only if `opened == ctx(label, opened[prefix:])`.

```python
import pqbox

LABEL = "notes/v1/share"
pk, sk = pqbox.kem_keygen()                       # on the recipient's device
box = pqbox.seal(pk, ctx(LABEL, b"meeting at 10"))
opened = pqbox.open(sk, box)                      # pqbox-max only: no allow_suites
body = opened[len(LABEL) + 5:]
if opened != ctx(LABEL, body):
    raise ValueError("wrong label")
```

Rules:

- **Never pass `allow_suites` / `allowSuites` / a wider `SuitePolicy`.** The default accepts only
  `pqbox-max`, so nobody can push the app onto a weaker suite by handing it an `xwing` key. Using
  Any non-default suite is a documented exception, not a setting.
  `pqbox-paranoid` is **not recommended for new keys**: its Classic McEliece component is
  discouraged for new developments by the
  [BSI](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.html)
  (1 October 2026) after the 2026 cryptanalysis
  ([ePrint 2026/1630](https://eprint.iacr.org/2026/1630),
  [ePrint 2026/1984](https://eprint.iacr.org/2026/1984); neither is a practical attack), so
  the suite no longer adds a dependable defense against a lattice break. As a hybrid it still
  holds as long as ML-KEM-1024 or P-384 holds. Use `pqbox-max` for production.
  `pqbox-hqc` (`suite-hqc`) is an explicitly experimental alternative for evaluation only: it
  uses a pinned HQC draft backend, with no new signature family or independent audit.
- **Sealed boxes do not say who sent them.** When the recipient must know the sender, the sender
  also signs: it signs `ctx("<app>/v<N>/<purpose>-sig", sha256(recipient_public_key), body)` with
  its [signing key](#signatures) and puts `body` and the signature inside the sealed plaintext.
  Binding the recipient's key stops a recipient from forwarding the signed message to a third
  party as if it had been sent to them.
- Several recipients: one sealed box per recipient, or a random data key sealed to each recipient
  and the data encrypted once with [AEAD](#encrypting-local-data-at-rest).
- Sealed boxes reveal the plaintext's length. Pad the body in the app format when length matters.

## Encrypting local data at rest

Use **pqbox AEAD, XChaCha20-Poly1305** (the default algorithm), with a **32-byte key from
`generate_key`** and an **AAD built with `ctx`** from the app, the format version and the record:

```text
key = generate_key()                                   (once, then stored as a secret)
aad = ctx("<app>/v<N>/<purpose>", record_id)
blob = version_byte ‖ encrypt(key, plaintext, aad)
```

```ts
import { generateKey, encrypt, decrypt } from "pqbox";

const key = generateKey();
const aad = ctx("notes/v1/record", new TextEncoder().encode("note-42"));
const ct = encrypt(key, new TextEncoder().encode("secret text"), { aad });
const pt = decrypt(key, ct, { aad });               // throws PqboxError (Decrypt) if anything changed
```

Rules:

- **pqbox draws the nonce.** `encrypt` makes a fresh random 24-byte nonce for every call and stores
  it in the output. Do not generate, store or reuse nonces yourself; never call `encrypt_raw`.
- **Do not pass an `algorithm`.** XChaCha20-Poly1305 has no practical message limit per key.
  AES-256-GCM is allowed only when a protocol requires it, as a documented exception, with key
  rotation before 2^32 messages.
- **The AAD binds the ciphertext to where it belongs.** With the record id in the AAD, a
  ciphertext copied to another record, another app or another format version fails to decrypt
  instead of being read as the wrong data. Use the same id on encrypt and decrypt; never an empty
  AAD.
- **Keys are never derived from anything guessable** and never hard-coded. One key per app and
  purpose; derive sub-keys with [HKDF](#hashes-macs-and-key-derivation) rather than reusing one
  key for two purposes.
- To rotate keys or to change a password cheaply, encrypt data under a random **data key**, and
  store that key encrypted under a key-encryption key (from the keychain, a sealed box or a
  password) with the AAD `ctx("<app>/v<N>/dek-wrap", key_id)`.

## Password-protected data

Derive the key with **`derive_key(password, salt, params)` from a fresh `generate_salt()`**, then
use [AEAD](#encrypting-local-data-at-rest):

```text
salt = generate_salt()                                  (16 random bytes, new for every blob)
key  = derive_key(password, salt, m=65536 KiB, t=3, p=1, length=32)
blob = version_byte ‖ salt ‖ encrypt(key, plaintext, ctx("<app>/v<N>/<purpose>", record_id))
```

```python
import pqbox

VERSION = 1                                   # v1: Argon2id m=65536 KiB, t=3, p=1, 32-byte key
LABEL = "vault/v1/backup"

salt = pqbox.password_generate_salt()
key = pqbox.password_derive_key(password, salt, length=32, m_cost=65536, t_cost=3, p_cost=1)
blob = bytes([VERSION]) + salt + pqbox.encrypt(key, data, aad=ctx(LABEL, backup_id))

# Reading it back
if blob[0] != VERSION:
    raise ValueError("unsupported backup version")
salt, ct = blob[1:17], blob[17:]
key = pqbox.password_derive_key(password, salt, length=32, m_cost=65536, t_cost=3, p_cost=1)
data = pqbox.decrypt(key, ct, aad=ctx(LABEL, backup_id))   # Decrypt error: wrong password or tampered
```

Rules:

- **A fresh salt for every password and every blob**, stored in clear next to the ciphertext.
  Never a constant salt, never the user name.
- **Use the default costs, written as constants of the format version** (64 MiB, 3 passes,
  1 lane, 32-byte key). Do not read the costs from the stored blob: costs that come with the data
  come from whoever wrote it. Raising the costs is a new format version. Never raise the limits
  (`derive_key_with_limits`, `max_*_cost`) for data from outside the app.
- The derived key is an AEAD key, never a password verifier and never shown, logged or stored.
- Need several keys from one password (one to encrypt, one to MAC)? Derive one key, then expand it
  with HKDF, one `info` label per key. Never use the same derived key for two purposes.
- A wrong password and a tampered blob both give `Decrypt`; the app says "wrong password or
  damaged file", never which.
- Run the derivation off the UI thread (it uses 64 MiB and takes on the order of a tenth of a
  second natively, more in WebAssembly).

## Storing password verifiers

To check a login password, store **`password_hash(password)`** (an Argon2id PHC string with its
own salt and costs) and check it with **`password_verify(password, phc)`**:

- Default costs; the PHC string is stored as is.
- `password_verify` refuses PHC strings above 256 MiB, 10 passes or 8 lanes before allocating
  anything. Keep those limits; rate-limit verification attempts per account and per address.
- Never compare hashes yourself, never store an unsalted or fast hash (SHA-256, HMAC) of a
  password, and never use `derive_key` output as a verifier.

## Signatures

Use **pqbox composite signatures with `pqbox-max`** (ML-DSA-87 + ECDSA P-384; both must verify).

```text
signed_message = ctx("<app>/v<N>/<purpose>", field_1, …)
signature      = sign(secret_key, signed_message)
ok             = verify(signer_public_key, signed_message, signature)    (default policy)
```

```ts
import { signKeygen, sign, verify } from "pqbox";

const enc = new TextEncoder();
const { publicKey, secretKey } = signKeygen();       // pqbox-max
const msg = ctx("notes/v1/release", enc.encode("v1.2.3"), enc.encode("sha256:…"));
const sig = sign(secretKey, msg);
if (!verify(publicKey, msg, sig)) throw new Error("bad signature");
```

Rules:

- **Bind context.** pqbox binds the suite, its own domain and the signer's key into every
  signature, but not what the signature is *for*. Always sign `ctx(label, …)`, never raw
  application bytes, so a signature made for one purpose is never accepted for another.
- **Verify with the default policy** (no `allow_suites` / `allowSuites` / wider `SuitePolicy`):
  only `pqbox-max` signatures and keys are accepted.
- **Check the result.** In Python and JavaScript `verify` returns `False`/`false` for a bad
  signature and raises `PqboxError` for malformed input or a refused suite; treat both as a
  failure. In Rust it returns `Err`.
- **Pin who may sign.** Verify against a public key the app already trusts for that purpose;
  never against a key that arrives with the signed data.
- Sign whatever must not be replayed together with a counter, timestamp or nonce inside the
  `ctx` fields, and check it. Never deduplicate on the signature itself: a message can have more
  than one valid signature (see [THREAT_MODEL.md](../THREAT_MODEL.md#what-is-not-protected)).

## Hashes, MACs and key derivation

Use pqbox for all of them, always with a label:

| Need | Use | Input |
|---|---|---|
| Content hash, integrity, identifiers | SHA-256 (`sha256`); BLAKE3 for large files | `ctx("<app>/v<N>/<purpose>", data)` |
| MAC with a shared secret key | HMAC-SHA-256 (`hmac_sha256`, checked with `hmac_sha256_verify`) | key from `generate_key` or HKDF; message `ctx(label, …)` |
| Several keys from one secret | HKDF-SHA-256 (`hkdf_sha256`) | `info = "<app>/v<N>/<purpose>"`; `salt` empty or a stored random salt |

- HKDF takes a uniformly random input (a key from `generate_key`, a KEM shared secret, a
  `derive_key` output). It is not a password hash: passwords go through `derive_key`.
- SHA3-256 is available for formats that require it; do not mix hash functions within one
  format.
- Verify MACs with `hmac_sha256_verify` / `hmacSha256Verify` (constant time), never by computing
  the tag and comparing.

## Keys: storage, memory and logs

**Where secret keys live:**

| Platform | Store | Notes |
|---|---|---|
| macOS, iOS | Keychain (`kSecClassGenericPassword`, `…ThisDeviceOnly` accessibility) | not synced to other devices unless that is the point |
| Android | Keystore-backed encryption (wrap the pqbox key with a non-exportable Keystore AES key) | the pqbox key itself is plain bytes |
| Windows | Credential Manager or DPAPI | |
| Linux desktop | Secret Service (libsecret) | |
| Server | The platform's secret manager or KMS, injected at start | never in the repository or the image |
| Browser | IndexedDB | see below |

**Browser caveats.** pqbox keys are bytes, so they cannot be non-extractable WebCrypto
`CryptoKey`s. Anything stored in IndexedDB is readable by every script running on the same
origin: one XSS gives an attacker the keys. So:

- serve the app from its own origin (no shared origins, no third-party scripts), with a strict
  Content Security Policy and Subresource Integrity;
- when the threat model includes a compromised page, store keys in IndexedDB only encrypted
  under a [password-derived key](#password-protected-data) and unlock them per session;
- call `navigator.storage.persist()`, or the browser may evict the keys under storage pressure,
  and keep a recovery path (an exported, password-protected backup);
- IndexedDB is per origin: another subdomain or port sees nothing, and clearing site data deletes
  the keys.

**Memory.**

- Rust: pqbox secret types and outputs are zeroized on drop (`Zeroizing`, `ZeroizeOnDrop`). Keep
  them in those types; do not copy them into plain `Vec`s or `String`s.
- JavaScript: overwrite key and plaintext buffers with `.fill(0)` when done. This is best effort:
  JavaScript memory cannot be reliably wiped (see [THREAT_MODEL.md](../THREAT_MODEL.md)).
- Python: `bytes` cannot be wiped. Keep secrets in as few places as possible and short-lived.

**Logs and errors.** Never log, print, trace, send to analytics or put in an error message: secret
keys, derived keys, passwords, plaintexts, shared secrets or full ciphertexts. Log the pqbox error
`code` (`Decrypt`, `BadSignature`, `SuiteNotAllowed`…) and public identifiers only. Public keys
may be logged as their fingerprint.

## Constant-time comparisons

Never compare secrets, tags or derived values with `==`, `memcmp` or `Buffer.equals`:

- MAC tags: `hmac_sha256_verify` / `hmacSha256Verify`.
- Signatures, sealed boxes and AEAD ciphertexts are checked by `verify`, `open` and `decrypt`;
  never compare them to expected bytes.
- Any other two secret byte strings: in Rust, `pqbox::ct_eq(a, b)`. The Python and JavaScript
  packages export no general comparison; compare with a one-off HMAC instead, which pqbox checks
  in constant time:

  ```ts
  const k = generateKey();
  const equal = hmacSha256Verify(k, a, hmacSha256(k, b));
  ```

  ```python
  k = pqbox.generate_key()
  equal = pqbox.hmac_sha256_verify(k, a, pqbox.hmac_sha256(k, b))
  ```

Constant time is not guaranteed under a JavaScript JIT or WebAssembly engine (see
[THREAT_MODEL.md](../THREAT_MODEL.md)).

## What stays outside pqbox

Some cryptography is imposed by a protocol or a file format, and pqbox does not replace it. Use the
platform's or the ecosystem's standard, maintained implementation, never a hand-written one:

| Area | What it uses | Use |
|---|---|---|
| Transport | TLS 1.3 (with hybrid ML-KEM key exchange where the stack offers it) | the platform's TLS stack or `rustls` |
| Real-time media | WebRTC DTLS-SRTP | the browser or the WebRTC library |
| Nostr | secp256k1 Schnorr (BIP-340), NIP-44 | a maintained Nostr library |
| OAuth / OIDC | PKCE (`S256`), JOSE / JWT | the OAuth client library |
| One-time passwords | TOTP (RFC 6238), usually HMAC-SHA-1 | a TOTP library |
| WebAuthn / passkeys | ES256, EdDSA | the platform API |
| File formats | PDF, Office, ZIP, OpenPGP, SSH encryption and signatures | the format's reference library |

Each app documents every exception in a `## Cryptography` section of its README (or a
`CRYPTO.md`), one entry per exception:

```markdown
### TOTP (RFC 6238)
- What: second factor for logins.
- Why not pqbox: the RFC and every authenticator app use HMAC-SHA-1.
- Library: <name> <version>, pinned in <lockfile>.
- Secrets: TOTP seeds are stored encrypted with pqbox AEAD (label `app/v1/totp-seed`).
```

Wherever such a protocol needs a secret stored at rest (a TOTP seed, a Nostr private key, an OAuth
refresh token), that storage still uses pqbox AEAD as above.

## Dependency policy

Depend on pqbox 1.x, at least 1.1 (the first version with `derive_key`), and at least 1.2 in
Rust (the first version with cargo features):

| Ecosystem | Requirement |
|---|---|
| Cargo | `pqbox = { version = "1.2", default-features = false, features = [...] }` (any 1.x from 1.2) |
| npm | `"pqbox": "^1.1.0"` |
| PyPI | `pqbox>=1.1,<2` |

- Rust: enable only the features the app uses (README, [Choosing features](../README.md#choosing-features)).
  The default compiles `suite-max`, `suite-xwing` and `password`, so turn it off and list what
  the app calls; a build without a suite refuses that suite's objects with `SuiteNotEnabled`.
  `paranoid` only for apps that must read existing `pqbox-paranoid` objects.

  | The app uses | Cargo features (`default-features = false`) |
  |---|---|
  | AEAD, hashes, HKDF/HMAC only | none (`features = []`) |
  | Password-protected data or verifiers | `["password"]` |
  | Sealed boxes or signatures | `["suite-max"]`, plus `"password"` if it also uses Argon2id |
  | Interop with X-Wing tooling | add `"suite-xwing"` |

  ```toml
  pqbox = { version = "1.2", default-features = false, features = ["suite-max", "password"] }
  ```

- Commit the lockfile (`Cargo.lock`, `package-lock.json`, `uv.lock` / pinned requirements).
- Do not add another cryptography library for something pqbox covers.
- Let Dependabot propose updates daily, held for three days after a release so that a compromised
  version has time to be noticed and yanked:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: npm          # or cargo, pip
    directory: /
    schedule:
      interval: daily
    cooldown:
      default-days: 3
```

- Follow pqbox's [releases](https://github.com/maxgfr/pqbox/releases) and
  [security advisories](https://github.com/maxgfr/pqbox/security/advisories); a security fix is
  released as a patch on every registry at once.

## Audit checklist

Apply it to each app. Every "no" is either fixed or listed as a documented exception.

**Inventory**

- [ ] Every cryptographic operation goes through pqbox, or is listed in the app's
      `## Cryptography` section with its reason and library.
- [ ] No other library is used for an operation pqbox covers (encryption, signatures, KDF, MAC,
      hashing, password hashing).
- [ ] No use of `hazmat`, `encrypt_raw`/`decrypt_raw`, `kem_encapsulate`/`kemEncapsulate` or
      hand-built KEM + KDF + AEAD combinations.

**Suites and policy**

- [ ] Rust: `default-features = false`, with only the features the app uses (no `suite-xwing` or
      `paranoid` without a documented reason).
- [ ] Keys are generated with the default suite (`pqbox-max`).
- [ ] No `allow_suites`, `allowSuites`, `--allow-suite` or widened `SuitePolicy`, except a
      documented exception.

**Encryption**

- [ ] Data for another person, device or party is sealed to their `pqbox-max` public key, and
      that public key is authenticated by the app.
- [ ] Sealed plaintexts are `ctx(label, …)` and the label is checked after `open`.
- [ ] Sender authenticity, where needed, comes from a signature that binds the recipient's key.
- [ ] Data at rest uses `encrypt` with the default XChaCha20-Poly1305, a key from `generate_key`
      (or HKDF / `derive_key`), and a non-empty `ctx` AAD including the record id.
- [ ] No nonce is generated, stored or chosen by the app.

**Passwords**

- [ ] Password-encrypted data uses `derive_key` with a fresh `generate_salt()` per blob, stored
      next to the ciphertext.
- [ ] The Argon2id costs are constants of the format version (64 MiB, t=3, p=1, 32 bytes), not
      read from the data; limits are never raised for outside data.
- [ ] Login passwords are stored as `password_hash` PHC strings and checked with
      `password_verify`, with rate limiting.

**Signatures, hashes, MACs**

- [ ] Every signed message, MAC input, hash input and HKDF `info` carries a
      `<app>/v<N>/<purpose>` label, each used for a single purpose.
- [ ] Signatures are verified with the default policy against a pinned public key; both a `false`
      result and an exception are treated as failure.
- [ ] MACs are checked with `hmac_sha256_verify`; no secret is compared with `==`.

**Formats**

- [ ] Every stored or transmitted format starts with an app version byte.
- [ ] Unknown versions are refused with an explicit error; no fallback.
- [ ] Each version's labels and parameters are documented and defined as constants.

**Keys and secrets**

- [ ] Secret keys live in the OS keychain / keystore, a secret manager, or (browser) IndexedDB
      with the caveats above addressed.
- [ ] No key, password, derived key or plaintext reaches logs, analytics, crash reports or error
      messages.
- [ ] Rust keeps secrets in pqbox's zeroizing types; JavaScript clears buffers after use.

**Dependencies**

- [ ] pqbox is required as `1.2` (Cargo, with `default-features = false`)/`^1.1.0`/`>=1.1,<2`,
      with a committed lockfile.
- [ ] Dependabot runs daily with a three-day cooldown.
