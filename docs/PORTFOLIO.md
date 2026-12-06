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
- Use llm-connect 3.0.5 or newer in the same major for application-secret stores.
  It can read historical sealed-store records and reseal them with PQBox.
- Version every format, preserve authenticated historical readers, and commit
  a replacement only after successful decryption and durable storage. Never
  delete a vault as a migration strategy.
- Document genuine format/protocol exceptions in the app's CRYPTO.md. A
  non-extractable WebCrypto key needed by a historical wire format is one
  possible exception; do not claim that a raw browser key protects against XSS.
- Keep format fixtures, real integration tests and the dependency lockfile.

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

For GitHub Actions, callers can pin the reusable
`.github/workflows/consumer-policy.yml` workflow to a reviewed commit of
maxgfr/pqbox and pass that same commit as `policy-ref`. Set
`require-llm-connect: true` for a consumer of the shared AI library.
Do not use a floating branch or change the pin without reviewing the policy
update. The job has read-only repository permissions.
