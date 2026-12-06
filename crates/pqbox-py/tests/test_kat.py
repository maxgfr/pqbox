"""Frozen pqbox known answers (crates/pqbox-core/tests/vectors/pqbox, generated once by
``cargo run -p pqbox --example gen-kat --features paranoid,suite-hqc``), checked through the Python
bindings without generating any key: decapsulation, sealed-box opening and signature
verification must give the frozen results."""

import json
from pathlib import Path

import pytest

import pqbox
from pqbox import PqboxError

VECTORS = Path(__file__).resolve().parents[2] / "pqbox-core" / "tests" / "vectors" / "pqbox"
KAT = json.loads((VECTORS / "kat.json").read_text())


def entry(suite):
    (v,) = [v for v in KAT["suites"] if v["suite"] == suite]
    return v


def kem_secret_key(kem):
    if "secret_key_file" in kem:
        return (VECTORS / kem["secret_key_file"]).read_bytes()
    return bytes.fromhex(kem["secret_key"])


def test_every_suite_has_vectors():
    assert sorted(v["suite"] for v in KAT["suites"]) == sorted(pqbox.SUITES)


@pytest.mark.parametrize("suite", pqbox.SUITES)
def test_frozen_kem_and_sealed_box(suite):
    v = entry(suite)
    kem, sealed = v["kem"], v["seal"]
    sk = kem_secret_key(kem)
    allow = [suite]
    ss = pqbox.kem_decapsulate(sk, bytes.fromhex(kem["ciphertext"]), allow_suites=allow)
    assert ss.hex() == kem["shared_secret"]
    box = bytes.fromhex(sealed["sealed"])
    assert pqbox.open(sk, box, allow_suites=allow).hex() == sealed["plaintext"]
    with pytest.raises(PqboxError):
        pqbox.open(sk, box[:-1] + bytes([box[-1] ^ 1]), allow_suites=allow)
    if "public_key" in kem:
        # Encapsulating to the frozen public key gives a ciphertext the frozen key opens.
        ct, ss2 = pqbox.kem_encapsulate(bytes.fromhex(kem["public_key"]), allow_suites=allow)
        assert pqbox.kem_decapsulate(sk, ct, allow_suites=allow) == ss2


@pytest.mark.parametrize("suite", pqbox.SUITES)
def test_frozen_composite_signature(suite):
    v = entry(suite)["sign"]
    pk, msg, sig = (bytes.fromhex(v[k]) for k in ("public_key", "message", "signature"))
    assert pqbox.verify(pk, msg, sig, allow_suites=[suite])
    assert not pqbox.verify(pk, msg + b"!", sig, allow_suites=[suite])
    # The frozen secret key still parses and signs for the frozen public key.
    sig2 = pqbox.sign(bytes.fromhex(v["secret_key"]), msg, allow_suites=[suite])
    assert pqbox.verify(pk, msg, sig2, allow_suites=[suite])
