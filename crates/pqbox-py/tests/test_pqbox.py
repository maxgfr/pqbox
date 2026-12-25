"""Tests of the pqbox Python bindings."""

import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import get_args

import pytest

import pqbox
from pqbox import AeadAlgorithm, HashAlgorithm, PqboxError, Suite

FAST_SUITES = ["xwing", "pqbox-max", "pqbox-hqc"]
# Only pqbox-max is accepted by default; most tests exercise every suite on purpose.
ALL_SUITES = list(pqbox.SUITES)


def test_runtime_type_aliases():
    assert get_args(Suite) == pqbox.SUITES
    assert get_args(AeadAlgorithm) == ("xchacha20poly1305", "aes256gcm")
    assert get_args(HashAlgorithm) == ("sha256", "sha3-256", "blake3")


def test_shared_immutable_inputs_across_threads():
    pk, sk = pqbox.kem_keygen()
    verify_key, signing_key = pqbox.sign_keygen()
    message = bytes(range(256)) * 256

    def round_trip(index):
        data = message + bytes([index])
        opened = pqbox.open(sk, pqbox.seal(pk, data))
        assert pqbox.verify(verify_key, opened, pqbox.sign(signing_key, data))
        return opened

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(round_trip, range(8))) == [message + bytes([i]) for i in range(8)]


def test_optional_costs_use_defaults():
    phc = pqbox.password_hash("pw", m_cost=256, t_cost=1, p_cost=None)
    assert pqbox.password_verify("pw", phc, max_m_cost=None, max_t_cost=None, max_p_cost=None)
    salt = bytes(16)
    derived = pqbox.password_derive_key("pw", salt, length=None, m_cost=256, t_cost=1, p_cost=None)
    assert derived == pqbox.password_derive_key("pw", salt, length=32, m_cost=256, t_cost=1, p_cost=1)


def flip(data: bytes, index: int) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


@pytest.fixture(scope="module")
def paranoid_kem():
    return pqbox.kem_keygen("pqbox-paranoid")


@pytest.fixture(scope="module")
def paranoid_sign():
    return pqbox.sign_keygen("pqbox-paranoid")


def test_constants():
    assert pqbox.SUITES == ("xwing", "pqbox-max", "pqbox-paranoid", "pqbox-hqc")
    assert pqbox.DEFAULT_SUITE == "pqbox-max"
    assert isinstance(pqbox.__version__, str)
    assert issubclass(PqboxError, ValueError)


@pytest.mark.parametrize("suite", FAST_SUITES)
def test_kem_round_trip(suite):
    pk, sk = pqbox.kem_keygen(suite)
    assert pk[:3] == b"PQB" and pk[3] == 2
    ct, ss = pqbox.kem_encapsulate(pk, allow_suites=ALL_SUITES)
    assert len(ss) == 32
    assert pqbox.kem_decapsulate(sk, ct, allow_suites=ALL_SUITES) == ss
    _, other = pqbox.kem_keygen(suite)
    assert pqbox.kem_decapsulate(other, ct, allow_suites=ALL_SUITES) != ss


def test_default_suite_is_max():
    pk, _ = pqbox.kem_keygen()
    assert pk[5] == 0x02


@pytest.mark.parametrize("suite", FAST_SUITES)
def test_seal_round_trip_tamper_and_wrong_key(suite):
    pk, sk = pqbox.kem_keygen(suite)
    for msg in (b"", b"x", b"attack at dawn" * 100):
        sealed = pqbox.seal(pk, msg, allow_suites=ALL_SUITES)
        assert pqbox.open(sk, sealed, allow_suites=ALL_SUITES) == msg
    sealed = pqbox.seal(pk, b"secret", allow_suites=ALL_SUITES)
    for i in (0, 3, 6, 100, len(sealed) - 1):
        with pytest.raises(PqboxError):
            pqbox.open(sk, flip(sealed, i), allow_suites=ALL_SUITES)
    with pytest.raises(PqboxError) as exc:
        pqbox.open(sk, flip(sealed, len(sealed) - 1), allow_suites=ALL_SUITES)
    assert exc.value.code == "Decrypt"
    _, other = pqbox.kem_keygen(suite)
    with pytest.raises(PqboxError):
        pqbox.open(other, sealed, allow_suites=ALL_SUITES)
    with pytest.raises(PqboxError):
        pqbox.open(sk, sealed[:-1], allow_suites=ALL_SUITES)


@pytest.mark.parametrize("suite", FAST_SUITES)
def test_sign_round_trip_tamper_and_wrong_key(suite):
    pk, sk = pqbox.sign_keygen(suite)
    sig = pqbox.sign(sk, b"hello", allow_suites=ALL_SUITES)
    assert pqbox.verify(pk, b"hello", sig, allow_suites=ALL_SUITES)
    assert not pqbox.verify(pk, b"hellO", sig, allow_suites=ALL_SUITES)
    assert not pqbox.verify(pk, b"hello", flip(sig, 10), allow_suites=ALL_SUITES)
    assert not pqbox.verify(pk, b"hello", flip(sig, len(sig) - 1), allow_suites=ALL_SUITES)
    other, _ = pqbox.sign_keygen(suite)
    assert not pqbox.verify(other, b"hello", sig, allow_suites=ALL_SUITES)
    with pytest.raises(PqboxError):
        pqbox.verify(pk, b"hello", sig[:-1], allow_suites=ALL_SUITES)


def test_paranoid_kem_and_seal(paranoid_kem):
    pk, sk = paranoid_kem
    assert pk[5] == 0x03
    ct, ss = pqbox.kem_encapsulate(pk, allow_suites=ALL_SUITES)
    assert pqbox.kem_decapsulate(sk, ct, allow_suites=ALL_SUITES) == ss
    sealed = pqbox.seal(pk, b"for decades", allow_suites=ALL_SUITES)
    assert pqbox.open(sk, sealed, allow_suites=ALL_SUITES) == b"for decades"
    with pytest.raises(PqboxError):
        pqbox.open(sk, flip(sealed, len(sealed) - 1), allow_suites=ALL_SUITES)


def test_paranoid_sign(paranoid_sign):
    pk, sk = paranoid_sign
    sig = pqbox.sign(sk, b"archive", allow_suites=ALL_SUITES)
    assert pqbox.verify(pk, b"archive", sig, allow_suites=ALL_SUITES)
    assert not pqbox.verify(pk, b"archive", flip(sig, len(sig) - 1), allow_suites=ALL_SUITES)
    assert not pqbox.verify(pk, b"archivE", sig, allow_suites=ALL_SUITES)


def test_cross_suite_rejection():
    xpk, xsk = pqbox.kem_keygen("xwing")
    mpk, msk = pqbox.kem_keygen("pqbox-max")
    sealed = pqbox.seal(mpk, b"m", allow_suites=ALL_SUITES)
    with pytest.raises(PqboxError) as exc:
        pqbox.open(xsk, sealed, allow_suites=ALL_SUITES)
    assert exc.value.code == "SuiteMismatch"
    ct, _ = pqbox.kem_encapsulate(xpk, allow_suites=ALL_SUITES)
    with pytest.raises(PqboxError):
        pqbox.kem_decapsulate(msk, ct, allow_suites=ALL_SUITES)
    spk, ssk = pqbox.sign_keygen("pqbox-max")
    xspk, _ = pqbox.sign_keygen("xwing")
    sig = pqbox.sign(ssk, b"m", allow_suites=ALL_SUITES)
    with pytest.raises(PqboxError) as exc:
        pqbox.verify(xspk, b"m", sig, allow_suites=ALL_SUITES)
    assert exc.value.code == "SuiteMismatch"
    # A KEM key is not a signing key.
    with pytest.raises(PqboxError) as exc:
        pqbox.verify(mpk, b"m", sig, allow_suites=ALL_SUITES)
    assert exc.value.code == "WrongKind"


@pytest.mark.parametrize("suite", ["xwing", "pqbox-paranoid", "pqbox-hqc"])
def test_other_suites_must_be_allowed(suite, paranoid_kem, paranoid_sign):
    if suite != "pqbox-paranoid":
        (pk, sk), (spk, ssk) = pqbox.kem_keygen(suite), pqbox.sign_keygen(suite)
    else:
        (pk, sk), (spk, ssk) = paranoid_kem, paranoid_sign
    sealed = pqbox.seal(pk, b"m", allow_suites=[suite])
    ct, _ = pqbox.kem_encapsulate(pk, allow_suites=[suite])
    sig = pqbox.sign(ssk, b"m", allow_suites=[suite])
    calls = [
        lambda **kw: pqbox.seal(pk, b"m", **kw),
        lambda **kw: pqbox.open(sk, sealed, **kw),
        lambda **kw: pqbox.kem_encapsulate(pk, **kw),
        lambda **kw: pqbox.kem_decapsulate(sk, ct, **kw),
        lambda **kw: pqbox.sign(ssk, b"m", **kw),
        lambda **kw: pqbox.verify(spk, b"m", sig, **kw),
    ]
    for call in calls:
        for refused in ({}, {"allow_suites": []}, {"allow_suites": ["pqbox-max"]}):
            with pytest.raises(PqboxError) as exc:
                call(**refused)
            assert exc.value.code == "SuiteNotAllowed"
        call(allow_suites=[suite])
    assert pqbox.open(sk, sealed, allow_suites=[suite]) == b"m"
    assert pqbox.verify(spk, b"m", sig, allow_suites=[suite])


def test_allow_suites_argument_checks():
    pk, _ = pqbox.kem_keygen()
    # pqbox-max is always accepted; names are checked.
    assert pqbox.seal(pk, b"m", allow_suites=["xwing"])
    with pytest.raises(PqboxError):
        pqbox.seal(pk, b"m", allow_suites=["rsa"])
    with pytest.raises(TypeError):
        pqbox.seal(pk, b"m", allow_suites="xwing")
    with pytest.raises(TypeError):
        pqbox.seal(pk, b"m", ["xwing"])


def test_header_errors():
    pk, sk = pqbox.kem_keygen("xwing")
    with pytest.raises(PqboxError) as exc:
        pqbox.seal(b"nope", b"", allow_suites=ALL_SUITES)
    assert exc.value.code == "BadMagic"
    bad = bytearray(pk)
    bad[3] = 3
    with pytest.raises(PqboxError) as exc:
        pqbox.seal(bytes(bad), b"", allow_suites=ALL_SUITES)
    assert exc.value.code == "UnsupportedVersion"
    assert "UnsupportedVersion" in str(exc.value)
    bad = bytearray(pk)
    bad[5] = 0x7F
    with pytest.raises(PqboxError) as exc:
        pqbox.seal(bytes(bad), b"", allow_suites=ALL_SUITES)
    assert exc.value.code == "UnknownSuite"
    with pytest.raises(PqboxError):
        pqbox.kem_keygen("rsa")


@pytest.mark.parametrize("algorithm", ["xchacha20poly1305", "aes256gcm"])
def test_aead(algorithm):
    key = pqbox.generate_key()
    assert len(key) == 32
    ct = pqbox.encrypt(key, b"data", aad=b"hdr", algorithm=algorithm)
    assert pqbox.decrypt(key, ct, aad=b"hdr") == b"data"
    with pytest.raises(PqboxError):
        pqbox.decrypt(key, ct, aad=b"other")
    with pytest.raises(PqboxError):
        pqbox.decrypt(key, flip(ct, len(ct) - 1), aad=b"hdr")
    with pytest.raises(PqboxError):
        pqbox.decrypt(pqbox.generate_key(), ct, aad=b"hdr")
    with pytest.raises(PqboxError):
        pqbox.encrypt(b"short", b"data")


def test_hkdf_rfc5869_case_1():
    okm = pqbox.hkdf_sha256(
        bytes([0x0B] * 22), salt=bytes(range(0x00, 0x0D)), info=bytes(range(0xF0, 0xFA)), length=42
    )
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    with pytest.raises(PqboxError):
        pqbox.hkdf_sha256(b"k", length=255 * 32 + 1)


@pytest.mark.parametrize(
    "length", [-1, -(2**70), 255 * 32 + 1, 2**31, 2**60, 2**64 - 1, 2**64, 2**200]
)
def test_hkdf_rejects_out_of_range_lengths(length):
    # Regression: the length used to be allocated before it was checked, so 2**60 aborted the
    # interpreter, 2**64 - 1 raised PanicException, and negative values raised OverflowError.
    with pytest.raises(PqboxError) as exc:
        pqbox.hkdf_sha256(b"k", length=length)
    assert exc.value.code == "InvalidParams"
    assert len(pqbox.hkdf_sha256(b"k", length=255 * 32)) == 255 * 32
    assert pqbox.hkdf_sha256(b"k", length=0) == b""
    assert len(pqbox.hkdf_sha256(b"k")) == 32


@pytest.mark.parametrize("length", ["32", 32.0, None])
def test_hkdf_length_must_be_an_int(length):
    if length is None:
        assert len(pqbox.hkdf_sha256(b"k", length=length)) == 32
        return
    with pytest.raises(TypeError):
        pqbox.hkdf_sha256(b"k", length=length)


def test_hmac_rfc4231_case_2():
    tag = pqbox.hmac_sha256(b"Jefe", b"what do ya want for nothing?")
    assert tag.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    assert pqbox.hmac_sha256_verify(b"Jefe", b"what do ya want for nothing?", tag)
    assert not pqbox.hmac_sha256_verify(b"Jefe", b"what do ya want for nothing!", tag)
    assert not pqbox.hmac_sha256_verify(b"Jefe", b"what do ya want for nothing?", tag[:16])


def test_hashes():
    assert pqbox.sha256(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert pqbox.sha3_256(b"abc").hex() == (
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    )
    assert pqbox.blake3(b"").hex() == (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    )
    assert pqbox.hash(b"abc", "sha3-256") == pqbox.sha3_256(b"abc")
    assert pqbox.hash(b"abc") == pqbox.sha256(b"abc")
    with pytest.raises(PqboxError):
        pqbox.hash(b"abc", "md5")


def test_password():
    phc = pqbox.password_hash("correct horse", m_cost=256, t_cost=1)
    assert phc.startswith("$argon2id$v=19$m=256,t=1,p=1$")
    assert pqbox.password_verify("correct horse", phc)
    assert pqbox.password_verify(b"correct horse", phc)
    assert not pqbox.password_verify("wrong", phc)
    with pytest.raises(PqboxError) as exc:
        pqbox.password_verify("x", "not a hash")
    assert exc.value.code == "InvalidPasswordHash"
    # Argon2 reference implementation vector (also in the Rust KATs).
    ref = "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"
    assert pqbox.password_verify(b"password", ref)


PHC_SALT = "c29tZXNhbHRzb21lc2FsdA"
PHC_HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def phc_with(m, t, p):
    return f"$argon2id$v=19$m={m},t={t},p={p}${PHC_SALT}${PHC_HASH}"


@pytest.mark.parametrize(
    "m,t,p", [(4194304, 64, 1), (262145, 1, 1), (1024, 11, 1), (1024, 1, 9), (2**32 - 1, 1, 1)]
)
def test_password_verify_refuses_costs_above_the_limits(m, t, p):
    # Regression: m=4194304,t=64 (4 GiB, about two minutes of CPU) used to be verified.
    start = time.monotonic()
    with pytest.raises(PqboxError) as exc:
        pqbox.password_verify("x", phc_with(m, t, p))
    assert exc.value.code == "InvalidPasswordHash"
    assert time.monotonic() - start < 1.0


def test_password_limits_opt_in_and_argument_checks():
    assert (pqbox.ARGON2_MAX_M_COST, pqbox.ARGON2_MAX_T_COST, pqbox.ARGON2_MAX_P_COST) == (
        262144,
        10,
        8,
    )
    # Raising a limit explicitly lets a more expensive string be checked.
    assert not pqbox.password_verify("x", phc_with(1024, 11, 1), max_t_cost=11)
    phc = pqbox.password_hash("pw", m_cost=256, t_cost=1)
    assert pqbox.password_verify("pw", phc, max_m_cost=256, max_t_cost=1, max_p_cost=1)
    with pytest.raises(PqboxError) as exc:
        pqbox.password_verify("pw", phc, max_m_cost=255)
    assert exc.value.code == "InvalidPasswordHash"
    for bad in (-1, 2**32, 2**64):
        with pytest.raises(PqboxError) as exc:
            pqbox.password_verify("pw", phc, max_m_cost=bad)
        assert exc.value.code == "InvalidParams"
        with pytest.raises(PqboxError) as exc:
            pqbox.password_hash("pw", m_cost=bad)
        assert exc.value.code == "InvalidParams"
    # Hashing is held to the same default limits, so every hash it makes verifies by default.
    with pytest.raises(PqboxError) as exc:
        pqbox.password_hash("pw", m_cost=256, t_cost=11)
    assert exc.value.code == "InvalidParams"
    with pytest.raises(TypeError):
        pqbox.password_hash("pw", m_cost="256")


# Known answers of password_derive_key (the same as the Rust KATs in password.rs), cross-checked
# with OpenSSL's Argon2id through Node's crypto.argon2Sync.
KAT_SALT = bytes(range(16))
KAT_FAST = bytes.fromhex("8b34e4a5888ab048e962c074a314d5454f4f25bd88abe8e3d021388672c1d1a4")
KAT_DEFAULT = bytes.fromhex("0d1a3c6523c8f06e4e0af9c515aa5b5448cfebd6838f2d52c3d8b6ef8ddc3c2e")
KAT_LONG = bytes.fromhex(
    "914828cf539677b4fd45fd184695a148aa8df256471ad940ae873426074e91c8"
    "80ebdc5db5916dbcdc6f0d365eb21ee54acc19a3e53bc9ecfd60d6e80ff1c88b"
)
FAST_KDF = {"m_cost": 256, "t_cost": 1, "p_cost": 1}


def test_password_derive_key_known_answers():
    pw = "correct horse battery staple"
    assert pqbox.password_derive_key(pw, KAT_SALT, **FAST_KDF) == KAT_FAST
    assert pqbox.password_derive_key(pw.encode(), KAT_SALT, **FAST_KDF) == KAT_FAST
    assert pqbox.password_derive_key(pw, KAT_SALT) == KAT_DEFAULT
    assert pqbox.password_derive_key("pässwörd", b"\xa5" * 32, length=64, **FAST_KDF) == KAT_LONG


def test_password_derive_key_round_trip():
    salt = pqbox.password_generate_salt()
    assert len(salt) == pqbox.ARGON2_MIN_SALT_LENGTH == 16
    assert pqbox.password_generate_salt() != salt
    key = pqbox.password_derive_key("pw", salt, **FAST_KDF)
    assert len(key) == 32
    assert pqbox.password_derive_key("pw", salt, **FAST_KDF) == key
    assert pqbox.password_derive_key("pW", salt, **FAST_KDF) != key
    assert pqbox.password_derive_key("pw", pqbox.password_generate_salt(), **FAST_KDF) != key
    assert len(pqbox.password_derive_key("pw", salt, length=16, **FAST_KDF)) == 16


def test_password_derive_key_argument_checks():
    assert (pqbox.ARGON2_MIN_KEY_LENGTH, pqbox.ARGON2_MAX_KEY_LENGTH) == (16, 64)
    salt = bytes(16)
    bad_calls = [
        lambda: pqbox.password_derive_key("pw", bytes(15), **FAST_KDF),
        lambda: pqbox.password_derive_key("pw", salt, length=15, **FAST_KDF),
        lambda: pqbox.password_derive_key("pw", salt, length=65, **FAST_KDF),
        lambda: pqbox.password_derive_key("pw", salt, length=-1, **FAST_KDF),
        lambda: pqbox.password_derive_key("pw", salt, m_cost=1, t_cost=1),
        lambda: pqbox.password_derive_key("pw", salt, m_cost=2**32),
        lambda: pqbox.password_derive_key("pw", salt, m_cost=262145, t_cost=1),
        lambda: pqbox.password_derive_key("pw", salt, m_cost=256, t_cost=11),
        lambda: pqbox.password_derive_key("pw", salt, m_cost=256, t_cost=1, p_cost=9),
    ]
    for call in bad_calls:
        start = time.monotonic()
        with pytest.raises(PqboxError) as exc:
            call()
        assert exc.value.code == "InvalidParams"
        assert time.monotonic() - start < 1.0
    # Costs above the default limits need the explicit opt-in.
    key = pqbox.password_derive_key("pw", salt, m_cost=256, t_cost=11, max_t_cost=11)
    assert len(key) == 32
    with pytest.raises(TypeError):
        pqbox.password_derive_key("pw", salt, length="32")


@pytest.mark.parametrize("suite", ALL_SUITES)
def test_key_generation_on_a_small_thread_stack(suite):
    # 1 MiB is what CPython gives its threads on musl. An overflow kills the process, so this runs in another one.
    code = f"""
import threading, pqbox
threading.stack_size(1 << 20)
sizes = []
def generate():
    sizes.append([len(k) for f in (pqbox.kem_keygen, pqbox.sign_keygen) for k in f({suite!r})])
t = threading.Thread(target=generate); t.start(); t.join()
assert len(sizes) == 1
"""
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, (done.returncode, done.stderr)
