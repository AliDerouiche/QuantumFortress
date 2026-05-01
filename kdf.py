"""
HybridShield — core/kdf.py
Key Derivation Functions used across the protocol.

HKDF-SHA3-256 : hybrid KEM fusion (k_x25519 || k_mlkem)
HKDF-SHA3-512 : session key expansion (enc_key + mac_key + iv_seed)

All functions are fully deterministic — no random salt generation.
Per RFC 5869 §2.2: if no salt is provided, HKDF uses a string of HashLen zeros.
"""

import hmac
import hashlib


def hkdf_extract(salt: bytes, ikm: bytes, digest: str = "sha3_256") -> bytes:
    """HKDF-Extract: PRK = HMAC-H(salt, IKM)"""
    return hmac.new(salt, ikm, getattr(hashlib, digest)).digest()


def hkdf_expand(
    prk:    bytes,
    length: int,
    info:   bytes = b"",
    digest: str   = "sha3_256",
) -> bytes:
    """HKDF-Expand: OKM = T(1) || T(2) || ... || T(N)"""
    hash_len = hashlib.new(digest).digest_size
    n_blocks = (length + hash_len - 1) // hash_len
    t   = b""
    okm = b""
    for i in range(1, n_blocks + 1):
        t    = hmac.new(prk, t + info + bytes([i]), getattr(hashlib, digest)).digest()
        okm += t
    return okm[:length]


def hkdf(
    ikm:    bytes,
    length: int   = 32,
    salt:   bytes = b"",
    info:   bytes = b"HybridShield-v1",
    digest: str   = "sha3_256",
) -> bytes:
    """
    Full HKDF (Extract + Expand) — fully deterministic.

    RFC 5869 §2.2: empty salt → HKDF uses HashLen zero bytes as effective salt.
    Callers must NOT pass salt=None; use b"" for the default RFC behavior.
    """
    # RFC 5869 §2.2 default: HashLen zero bytes
    hash_len       = hashlib.new(digest).digest_size
    effective_salt = salt if salt else bytes(hash_len)
    prk = hkdf_extract(effective_salt, ikm, digest)
    return hkdf_expand(prk, length, info, digest)


def derive_session_keys(
    hybrid_secret: bytes,
    session_id:    bytes = b"",
) -> dict[str, bytes]:
    """
    Expand a 32-byte hybrid shared secret into three session keys.

    Fully deterministic: same inputs → same outputs, always.

    Args:
        hybrid_secret : 32-byte output from HybridKEM.encapsulate/decapsulate
        session_id    : 16-byte deterministic session ID from hkdf_sid()

    Returns:
        {"enc_key": 32 bytes, "mac_key": 32 bytes, "iv_seed": 12 bytes}
    """
    info = b"HybridShield-session-v1"
    if session_id:
        info = info + b":" + session_id

    # Expand to 76 bytes: 32 (enc) + 32 (mac) + 12 (iv_seed)
    okm = hkdf(
        ikm=hybrid_secret,
        length=76,
        salt=b"",          # deterministic — RFC 5869 §2.2 zero-salt
        info=info,
        digest="sha3_512",
    )

    return {
        "enc_key":  okm[0:32],
        "mac_key":  okm[32:64],
        "iv_seed":  okm[64:76],
    }
