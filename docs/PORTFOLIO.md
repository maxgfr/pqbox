# Portfolio migration and integration policy

This complements [INTEGRATION.md](INTEGRATION.md). The [December 3 NIST
statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
recommends accelerating migration, prioritising higher-risk systems, and
reaffirms confidence in the NIST post-quantum standards. The [December 5
OpenAI/Anthropic statement](https://openai.com/index/joint-statement-recent-advances-cryptography/)
does not change that assessment. Follow [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
and use the stable default PQBox suite (ML-KEM-1024, ML-DSA-87 plus P-384);
experimental suites are not a substitute for standardised primitives.

- Keep app-owned cryptography in PQBox. Do not replace standard TLS, OAuth,
  WebRTC, TOTP, PDF, or other mandated protocol implementations.
- Use the latest compatible PQBox and llm-connect releases for application-secret
  stores (the December 7 rollout uses PQBox 1.4.0 and llm-connect 3.0.7).
  It can read historical sealed-store records and reseal them with PQBox.
- Version every format, preserve authenticated historical readers, and commit
  a replacement only after successful decryption and durable storage. Never
  delete a vault as a migration strategy.
- Document genuine format/protocol exceptions in the app's CRYPTO.md. A
  non-extractable WebCrypto key needed by a historical wire format is one
  possible exception; do not claim that a raw browser key protects against XSS.
- Keep format fixtures, real integration tests and the dependency lockfile.

## Post-quantum coverage is a property of each data path

A PQBox dependency or a PQ signature is not proof that every byte is protected
against a future quantum adversary. Check confidentiality, authentication and
key distribution separately.

- For application-owned public-key encryption, use a standardised ML-KEM suite
  (the stable `pqbox-max` hybrid includes ML-KEM-1024). Never accept a
  classical-only encryption path for a new confidential object.
- For application-owned symmetric encryption, use a high-entropy 256-bit key
  and the authenticated PQBox format. A hybrid KEM is needed when establishing
  a key with a public key, not for every local ciphertext.
- Historical classical formats are a read-only migration boundary, not an
  assurance that previously captured ciphertext is protected. Old ciphertext
  may already have been copied; document this limitation, retain recovery keys
  and reseal authenticated records when feasible.
- TLS and WebRTC/DTLS-SRTP are protocol boundaries, not blanket PQ assurance.
  A transport negotiated by the browser is not guaranteed post-quantum.
  Takeone and Obscura therefore add a PQBox AEAD layer to their own private
  media/data transport, independent of DTLS. These changes are versioned and
  must be validated/merged before claiming deployed coverage. Obscura's WHIP
  integration still belongs to the external platform.
  Ephemeral signs presenter state using ML-DSA-87 plus P-384; this is an
  authentication claim, not a confidentiality claim for all WebRTC traffic.
  Swarmdeck's torrent interoperability is likewise not a PQ private file
  transfer protocol. For confidential transport requiring long-term
  protection, explicitly design and test application-layer encryption or
  use a validated PQ-capable protocol; never silently downgrade.
  New room links must not negotiate with peers that omit this protection;
  old ephemeral links should be recreated. Older browsers without encoded
  transforms must receive a clear compatibility error instead of sending
  unprotected private media.
- Nostr's required classical signatures, PDF encryption formats and TOTP
  interoperability are separate protocol claims. Do not market the whole
  application as quantum-safe merely because its vault uses PQBox.
- Keep Cursus on its currently deployed format as explicitly requested by the
  owner. Dependency upgrades must preserve existing ciphertext and frozen format
  fixtures; the December 7 rollout updates PQBox to 1.4.0 without changing the
  format. Loyalty Card Vault likewise requires migration tests against its
  deployed historical vaults.

## Browser application frames

The JavaScript package provides `createFrameSealer` and `createFrameOpener`
for an application that owns an encrypted data channel or encoded media
stream. They apply the existing XChaCha20-Poly1305 AEAD with a random nonce,
a length-delimited session/domain context and an authenticated 64-bit counter.
For reliable ordered channels use `reception: "ordered"`; for encoded media
that can lose or reorder frames use `reception: "window128"`. The receiver
advances only after authentication and rejects repeated frames. The end of a
stream is not authenticated: whoever controls the transport can drop the last
frames unnoticed, so send an explicit final message as a payload when
completeness matters. No fallback
to an unprotected frame or different AEAD algorithm is supported.

Derive separate keys from a high-entropy secret for each direction, distinct
stream and fresh authenticated connection context, using HKDF-SHA-256.
For public-key establishment use the stable sealed-box suite instead of
classical-only exchange. Close the frame state when that connection closes;
never reuse a key with reset counters. Account for `FRAME_OVERHEAD` in
transport message-size limits and preserve any app-level type framing inside
the authenticated ciphertext. These helpers are not a substitute for SFrame,
DTLS, TLS, user authentication, secure link distribution or protocol-specific
interoperability checks.

## Dependency gate

Use a reviewed, pinned copy of the repository's read-only checker with Python
3.11 or newer:

```sh
python3 scripts/check-integration.py /path/to/app --require-pqbox
python3 scripts/check-integration.py /path/to/ai-app --require-llm-connect
```

The first command checks the locked PQBox version; the second also checks the
shared secret-store library. Apps without app-owned encryption do not require
a cryptographic dependency merely to pass a gate. The checker does not read
secret values, and cannot validate a protocol or key-handling design. A clean
report is a supply-chain gate, not a FIPS 140 validation or security certification.
It reads resolved package versions (not dependency selectors) from npm, Cargo,
uv, Poetry, pnpm, Yarn and Bun text lockfiles. Unrecognized versions of the
required libraries and unreadable lockfiles fail the gate; it does not verify
the provenance or integrity of the resolved packages.
In a `Cargo.lock` it also refuses `ecdsa` 0.17.0 and 0.17.0-rc.23
(RUSTSEC-2026-0662). That defect concerns P-521 only, so PQBox signatures made
with these versions stay valid and no PQBox key needs to be rotated.

For GitHub Actions, callers can pin the reusable
`.github/workflows/consumer-policy.yml` workflow to a reviewed commit of
maxgfr/pqbox and pass that same commit as `policy-ref`. Set
`require-llm-connect: true` if the direct PQBox consumer also uses the shared
AI library. Apps that only depend on llm-connect or llm-models do not need a
separate PQBox workflow or topic; the producer and its lockfile gate cover the
shared secret store.
Do not use a floating branch or change the pin without reviewing the policy
update. The job has read-only repository permissions.
