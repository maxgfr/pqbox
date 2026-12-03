# pqbox (Python)

Python bindings of [pqbox](https://github.com/maxgfr/pqbox), a post-quantum crypto toolkit with a
Rust core that wraps RustCrypto crates. One `abi3` wheel per platform supports CPython 3.9 and later.

```sh
pip install pqbox
```

```python
import pqbox

# Sealed box to a hybrid ML-KEM-1024 + P-384 key (default suite "pqbox-max").
pk, sk = pqbox.kem_keygen()
box = pqbox.seal(pk, b"attack at dawn")
assert pqbox.open(sk, box) == b"attack at dawn"

# Composite ML-DSA-87 + ECDSA P-384 signature: both must verify.
spk, ssk = pqbox.sign_keygen()
sig = pqbox.sign(ssk, b"release v1.0")
assert pqbox.verify(spk, b"release v1.0", sig)

# Symmetric encryption, hashing, passwords.
key = pqbox.generate_key()
ct = pqbox.encrypt(key, b"data", aad=b"header")
assert pqbox.decrypt(key, ct, aad=b"header") == b"data"
digest = pqbox.blake3(b"data")
phc = pqbox.password_hash("correct horse battery staple")
assert pqbox.password_verify("correct horse battery staple", phc)
```

Suites: `"xwing"` (compat only), `"pqbox-max"` (default), `"pqbox-paranoid"` (adds Classic McEliece
and SLH-DSA; large keys). Errors raise `pqbox.PqboxError` (a `ValueError`) with a `code` attribute.

See the [main README](https://github.com/maxgfr/pqbox#readme) for the algorithms, the wire format
and the security notes.
