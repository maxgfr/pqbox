"""Post-quantum crypto toolkit: hybrid KEMs, sealed boxes, composite signatures, AEAD, KDF,
hashing and Argon2id, backed by a Rust core.

Binary inputs and outputs use ``bytes``. Serialized keys, ciphertexts, signatures and sealed
boxes start with the ``PQB`` header (magic, format version, object type, suite id).

Suite policy: the functions that read keys, ciphertexts, signatures or sealed boxes accept
``pqbox-max`` objects only, unless other suites are named in their keyword-only
``allow_suites`` argument. Anything else raises ``PqboxError`` with code ``"SuiteNotAllowed"``.
``xwing`` is for compatibility; ``pqbox-paranoid`` relies on SLH-DSA from a pre-1.0, unaudited
crate (``slh-dsa`` 0.2.0) and is experimental; ``pqbox-hqc`` is also experimental and uses
a pinned HQC draft backend.
"""

from typing import Final, Literal, Optional, Sequence, Tuple, Union

__version__: Final[str]

Suite = Literal["xwing", "pqbox-max", "pqbox-paranoid", "pqbox-hqc"]
AeadAlgorithm = Literal["xchacha20poly1305", "aes256gcm"]
HashAlgorithm = Literal["sha256", "sha3-256", "blake3"]

SUITES: Final[Tuple[str, ...]]
"""The suites compiled into this build: ``("xwing", "pqbox-max", "pqbox-paranoid", "pqbox-hqc")`` for the
published wheels."""

DEFAULT_SUITE: Final[str]
"""The default suite, ``"pqbox-max"``."""

class PqboxError(ValueError):
    """Raised by every pqbox operation that fails.

    The message reads ``"<code>: <description>"``; ``code`` is a stable name such as
    ``"Decrypt"``, ``"BadMagic"``, ``"UnsupportedVersion"``, ``"SuiteMismatch"`` or
    ``"SuiteNotAllowed"``.
    """

    code: str

def kem_keygen(suite: Union[Suite, str] = "pqbox-max") -> Tuple[bytes, bytes]:
    """Generate a KEM key pair. Returns ``(public_key, secret_key)``.

    ``"pqbox-hqc"`` is experimental and uses a pinned draft backend.
    ``"pqbox-paranoid"`` key generation takes noticeably longer and yields a 1.3 MB public key.
    """

def kem_encapsulate(
    public_key: bytes, *, allow_suites: Optional[Sequence[str]] = None
) -> Tuple[bytes, bytes]:
    """Encapsulate a fresh 32-byte shared secret. Returns ``(ciphertext, shared_secret)``."""

def kem_decapsulate(
    secret_key: bytes, ciphertext: bytes, *, allow_suites: Optional[Sequence[str]] = None
) -> bytes:
    """Recover the 32-byte shared secret from a ciphertext.

    A ciphertext made for another key of the same suite yields an unrelated secret, not an error.
    """

def sign_keygen(suite: Union[Suite, str] = "pqbox-max") -> Tuple[bytes, bytes]:
    """Generate a composite signing key pair. Returns ``(public_key, secret_key)``."""

def sign(secret_key: bytes, message: bytes, *, allow_suites: Optional[Sequence[str]] = None) -> bytes:
    """Sign ``message`` with every component algorithm of the key's suite."""

def verify(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    allow_suites: Optional[Sequence[str]] = None,
) -> bool:
    """Return ``True`` if every component signature verifies, ``False`` otherwise.

    Raises ``PqboxError`` for malformed input, a signature of another suite or a suite that is
    not allowed. Never use a signature as a unique identifier (see THREAT_MODEL.md).
    """

def seal(public_key: bytes, plaintext: bytes, *, allow_suites: Optional[Sequence[str]] = None) -> bytes:
    """Encrypt ``plaintext`` anonymously to a KEM public key (sealed box)."""

def open(secret_key: bytes, sealed: bytes, *, allow_suites: Optional[Sequence[str]] = None) -> bytes:
    """Decrypt a sealed box. Raises ``PqboxError`` (code ``"Decrypt"``) if it was tampered with
    or sealed to another key."""

def generate_key() -> bytes:
    """Return a fresh random 32-byte AEAD key."""

def encrypt(
    key: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    algorithm: Union[AeadAlgorithm, str] = "xchacha20poly1305",
) -> bytes:
    """Encrypt with a random nonce. The output carries a header naming the cipher.

    With ``"aes256gcm"`` the nonce is 96 random bits: encrypt at most about 2**32 messages under
    one key (NIST SP 800-38D), then rotate it. The default XChaCha20-Poly1305 has a 192-bit nonce
    and no practical limit; prefer it for long-lived keys.
    """

def decrypt(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """Decrypt the output of :func:`encrypt` with the same key and ``aad``."""

HKDF_MAX_LENGTH: Final[int]
"""Largest HKDF-SHA-256 output, 8160 bytes."""

ARGON2_MAX_M_COST: Final[int]
"""Default limit on the Argon2id memory cost, 262144 KiB (256 MiB)."""

ARGON2_MAX_T_COST: Final[int]
"""Default limit on the Argon2id passes, 10."""

ARGON2_MAX_P_COST: Final[int]
"""Default limit on the Argon2id lanes, 8."""

ARGON2_MIN_SALT_LENGTH: Final[int]
"""Shortest salt :func:`password_derive_key` accepts, 16 bytes."""

ARGON2_MIN_KEY_LENGTH: Final[int]
"""Shortest key :func:`password_derive_key` derives, 16 bytes."""

ARGON2_MAX_KEY_LENGTH: Final[int]
"""Longest key :func:`password_derive_key` derives, 64 bytes."""

def hkdf_sha256(ikm: bytes, salt: bytes = b"", info: bytes = b"", length: Optional[int] = None) -> bytes:
    """HKDF-SHA-256 (RFC 5869).

    ``length`` is an ``int`` from 0 to 8160 or ``None`` for 32 bytes. Out-of-range integers raise
    ``PqboxError`` (code ``"InvalidParams"``) before allocation. Other types raise ``TypeError``.
    """

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC-SHA-256 (RFC 2104), 32 bytes."""

def hmac_sha256_verify(key: bytes, message: bytes, tag: bytes) -> bool:
    """Check an HMAC-SHA-256 tag in constant time."""

def sha256(data: bytes) -> bytes:
    """SHA-256 digest (32 bytes)."""

def sha3_256(data: bytes) -> bytes:
    """SHA3-256 digest (32 bytes)."""

def blake3(data: bytes) -> bytes:
    """BLAKE3 digest (32 bytes)."""

def hash(data: bytes, algorithm: Union[HashAlgorithm, str] = "sha256") -> bytes:
    """Digest ``data`` with ``algorithm``."""

def password_hash(
    password: Union[bytes, str],
    m_cost: Optional[int] = None,
    t_cost: Optional[int] = None,
    p_cost: Optional[int] = None,
) -> str:
    """Hash a password with Argon2id (memory in KiB) and return a PHC string.

    Defaults are 65536 KiB, 3 passes and 1 lane.
    Costs above the default limits (``ARGON2_MAX_M_COST``, ``ARGON2_MAX_T_COST``,
    ``ARGON2_MAX_P_COST``) raise ``PqboxError`` (``"InvalidParams"``), so every hash made here
    verifies with the default limits.
    """

def password_verify(
    password: Union[bytes, str],
    phc: str,
    *,
    max_m_cost: Optional[int] = None,
    max_t_cost: Optional[int] = None,
    max_p_cost: Optional[int] = None,
) -> bool:
    """Check a password against an Argon2id PHC string.

    Returns ``False`` for a wrong password; raises ``PqboxError`` (``"InvalidPasswordHash"``) for
    a malformed string or one whose costs exceed the limits. The costs are checked before any
    memory is allocated. Raise the limits only for PHC strings from a trusted source. With the
    defaults (262144 KiB, 10 passes and 8 lanes), one verification uses up to 256 MiB.
    """

def password_generate_salt() -> bytes:
    """A fresh random 16-byte salt for :func:`password_derive_key`."""

def password_derive_key(
    password: Union[bytes, str],
    salt: bytes,
    *,
    length: Optional[int] = None,
    m_cost: Optional[int] = None,
    t_cost: Optional[int] = None,
    p_cost: Optional[int] = None,
    max_m_cost: Optional[int] = None,
    max_t_cost: Optional[int] = None,
    max_p_cost: Optional[int] = None,
) -> bytes:
    """Derive a key from a password and a stored salt with Argon2id (version 0x13, no secret, no
    associated data): the same inputs always give the same key.

    ``salt`` must be at least 16 bytes (use :func:`password_generate_salt` and store it with the
    data). ``length`` is 16 to 64 bytes (default 32). Costs (memory in KiB) default to those of
    :func:`password_hash` and are checked against the ``max_*`` limits before any memory is
    allocated; raise the limits only for costs from a trusted source. Anything out of range raises
    ``PqboxError`` (``"InvalidParams"``). Keep keys for different purposes apart with distinct
    salts, or expand one derived key with :func:`hkdf_sha256` and one ``info`` label per purpose.
    """
