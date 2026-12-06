# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/maxgfr/pqbox/security/advisories/new). Do
not open a public issue. Include:

- the affected component (Rust core, CLI, Python or JavaScript package) and version;
- the suite involved (`xwing`, `pqbox-max`, `pqbox-paranoid`, `pqbox-hqc`), if any;
- a description and, ideally, a minimal reproduction.

You will get an acknowledgement within a few days. Fixes are released as patch versions on
crates.io, PyPI and npm at the same time, with an advisory once users can upgrade.

## Supported versions

Only the latest released version receives security fixes.

## Scope

In scope:

- the combiners;
- the composite signature framing;
- the wire format and its parsers;
- the bindings;
- the CLI;
- the build and release pipeline.

Bugs in the underlying cryptographic crates (RustCrypto, libcrux, `classic-mceliece-rust`) should be
reported to those projects as well. pqbox will pin a fixed version as soon as one exists.

[THREAT_MODEL.md](THREAT_MODEL.md) describes what pqbox does and does not protect against.
Known limitations listed there, such as JavaScript memory not being wipeable, are not
vulnerabilities.
