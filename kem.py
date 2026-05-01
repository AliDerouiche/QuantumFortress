"""
HybridShield — core/kem.py
Hybrid Key Encapsulation Mechanism: X25519 (classical) + ML-KEM-768 (post-quantum)
Combined via HKDF-SHA3-256 → quantum-safe shared secret

Standards:
  - ML-KEM-768 : FIPS 203 (NIST, August 2024)
  - X25519     : RFC 7748
  - HKDF       : RFC 5869 (with SHA3-256 digest)

Salt strategy (RFC 5869 §2.2):
  When salt is empty, HKDF uses a string of HashLen zero bytes.
  Both encapsulator and decapsulator call hkdf_sha3_256 with the same
  deterministic salt — the entropy comes from k_x25519 ‖ k_mlkem.
"""

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import pqcrypto.kem.ml_kem_768 as mlkem


# ── Constants ───────────────────────────────────────────────────────────────

X25519_PUB_LEN = 32
MLKEM_PK_LEN   = 1184
MLKEM_SK_LEN   = 2400
MLKEM_CT_LEN   = 1088
HYBRID_CT_LEN  = X25519_PUB_LEN + MLKEM_CT_LEN   # 1120 bytes


# ── HKDF-SHA3-256 ───────────────────────────────────────────────────────────

def hkdf_sha3_256(
    ikm:    bytes,
    length: int   = 32,
    salt:   bytes = b"",
    info:   bytes = b"HybridShield-v1",
) -> bytes:
    """
    HKDF with SHA3-256 digest (RFC 5869).

    Salt = b"" → RFC 5869 §2.2 default: string of HashLen (32) zero bytes.
    Both encapsulator and decapsulator must pass identical salt and info.
    """
    effective_salt = salt if salt else b"\x00" * 32
    prk = hmac.new(effective_salt, ikm, hashlib.sha3_256).digest()

    n_blocks = (length + 31) // 32
    t = b""
    okm = b""
    for i in range(1, n_blocks + 1):
        t    = hmac.new(prk, t + info + bytes([i]), hashlib.sha3_256).digest()
        okm += t

    return okm[:length]


# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class HybridPublicKey:
    """Public key bundle transmitted during handshake (1216 bytes total)."""
    x25519_pub: bytes    # 32 bytes
    mlkem_pub:  bytes    # 1184 bytes

    def serialize(self) -> bytes:
        if len(self.x25519_pub) != X25519_PUB_LEN:
            raise ValueError(f"x25519_pub must be {X25519_PUB_LEN} bytes")
        if len(self.mlkem_pub) != MLKEM_PK_LEN:
            raise ValueError(f"mlkem_pub must be {MLKEM_PK_LEN} bytes")
        return self.x25519_pub + self.mlkem_pub

    @classmethod
    def deserialize(cls, data: bytes) -> "HybridPublicKey":
        expected = X25519_PUB_LEN + MLKEM_PK_LEN
        if len(data) != expected:
            raise ValueError(f"Expected {expected} bytes, got {len(data)}")
        return cls(x25519_pub=data[:X25519_PUB_LEN], mlkem_pub=data[X25519_PUB_LEN:])


@dataclass
class HybridPrivateKey:
    """Private key bundle — never transmitted."""
    x25519_priv: X25519PrivateKey
    mlkem_priv:  bytes    # 2400 bytes


@dataclass
class HybridKeyPair:
    """Full key pair with accessible public key."""
    private:    HybridPrivateKey
    public_key: HybridPublicKey


@dataclass
class EncapsulationResult:
    """Output of HybridKEM.encapsulate()."""
    ciphertext:    bytes    # 1120 bytes
    shared_secret: bytes    # 32 bytes


# ── HybridKEM ────────────────────────────────────────────────────────────────

class HybridKEM:
    """
    Hybrid KEM: X25519 (classical) + ML-KEM-768 (post-quantum, FIPS 203).

    k_hybrid = HKDF-SHA3-256(k_x25519 || k_mlkem)

    Ciphertext layout (1120 bytes):
        [ 0: 32 ] ephemeral X25519 public key
        [32:1120] ML-KEM-768 ciphertext
    """

    @staticmethod
    def generate_keypair() -> HybridKeyPair:
        x25519_priv = X25519PrivateKey.generate()
        x25519_pub  = x25519_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        mlkem_pub, mlkem_sk = mlkem.generate_keypair()
        return HybridKeyPair(
            private=HybridPrivateKey(x25519_priv=x25519_priv, mlkem_priv=mlkem_sk),
            public_key=HybridPublicKey(x25519_pub=x25519_pub, mlkem_pub=mlkem_pub),
        )

    @staticmethod
    def encapsulate(
        recipient_pub: HybridPublicKey,
        salt: bytes    = b"",
        info: bytes    = b"HybridShield-v1",
    ) -> EncapsulationResult:
        # Classical: ephemeral X25519 ECDH
        eph_priv = X25519PrivateKey.generate()
        eph_pub  = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        k_x25519 = eph_priv.exchange(X25519PublicKey.from_public_bytes(recipient_pub.x25519_pub))

        # Post-quantum: ML-KEM-768
        mlkem_ct, k_mlkem = mlkem.encrypt(recipient_pub.mlkem_pub)

        # Hybrid fusion
        ikm           = k_x25519 + k_mlkem
        shared_secret = hkdf_sha3_256(ikm, length=32, salt=salt, info=info)
        del k_x25519, k_mlkem, ikm

        return EncapsulationResult(ciphertext=eph_pub + mlkem_ct, shared_secret=shared_secret)

    @staticmethod
    def decapsulate(
        keypair:    HybridKeyPair,
        ciphertext: bytes,
        salt: bytes = b"",
        info: bytes = b"HybridShield-v1",
    ) -> bytes:
        if len(ciphertext) != HYBRID_CT_LEN:
            raise ValueError(f"Expected {HYBRID_CT_LEN} bytes, got {len(ciphertext)}")

        eph_pub  = X25519PublicKey.from_public_bytes(ciphertext[:X25519_PUB_LEN])
        k_x25519 = keypair.private.x25519_priv.exchange(eph_pub)
        k_mlkem  = mlkem.decrypt(keypair.private.mlkem_priv, ciphertext[X25519_PUB_LEN:])

        ikm           = k_x25519 + k_mlkem
        shared_secret = hkdf_sha3_256(ikm, length=32, salt=salt, info=info)
        del k_x25519, k_mlkem, ikm

        return shared_secret
