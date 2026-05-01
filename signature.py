"""
HybridShield — core/signature.py
Post-quantum digital signatures using ML-DSA-65 (FIPS 204, NIST 2024)

ML-DSA-65 (formerly CRYSTALS-Dilithium3):
  - Public key  : 1952 bytes
  - Private key : 4032 bytes
  - Signature   : ~3309 bytes
  - Security    : NIST Level 3 (AES-192 equivalent)
  - API         : sign(secret_key, message), verify(public_key, message, signature)
"""

import hashlib
import struct
import time
from dataclasses import dataclass

import pqcrypto.sign.ml_dsa_65 as mldsa


PK_SIZE  = 1952
SK_SIZE  = 4032


@dataclass
class SigningKeyPair:
    public_key:  bytes   # 1952 bytes
    private_key: bytes   # 4032 bytes

    @property
    def key_id(self) -> bytes:
        """SHA3-256 fingerprint of the public key."""
        return hashlib.sha3_256(self.public_key).digest()

    @property
    def key_id_hex(self) -> str:
        return self.key_id.hex()


@dataclass
class SignedMessage:
    """
    Wire format:
        [2 bytes ] signature length (uint16 BE)
        [N bytes ] signature
        [4 bytes ] message length (uint32 BE)
        [M bytes ] message
        [32 bytes] signer key_id (SHA3-256 of public key)
    """
    signature:  bytes
    message:    bytes
    key_id:     bytes

    def serialize(self) -> bytes:
        return (
            struct.pack(">H", len(self.signature))
            + self.signature
            + struct.pack(">I", len(self.message))
            + self.message
            + self.key_id
        )

    @classmethod
    def deserialize(cls, data: bytes) -> "SignedMessage":
        off     = 0
        sig_len = struct.unpack(">H", data[off:off+2])[0]; off += 2
        sig     = data[off:off+sig_len];                    off += sig_len
        msg_len = struct.unpack(">I", data[off:off+4])[0]; off += 4
        msg     = data[off:off+msg_len];                    off += msg_len
        key_id  = data[off:off+32]
        return cls(signature=sig, message=msg, key_id=key_id)


class MLDSASigner:
    """
    ML-DSA-65 signing/verification.

    pqcrypto API:
        sign(secret_key, message)           → signature bytes
        verify(public_key, message, sig)    → True / False
    """

    def __init__(self, keypair: SigningKeyPair):
        self._kp = keypair

    @staticmethod
    def generate() -> "MLDSASigner":
        pk, sk = mldsa.generate_keypair()
        return MLDSASigner(SigningKeyPair(public_key=pk, private_key=sk))

    @property
    def public_key(self) -> bytes:
        return self._kp.public_key

    @property
    def key_id(self) -> bytes:
        return self._kp.key_id

    @property
    def key_id_hex(self) -> str:
        return self._kp.key_id_hex

    def sign(self, message: bytes) -> SignedMessage:
        """Sign arbitrary bytes. Internally signs SHA3-256(message)."""
        digest    = hashlib.sha3_256(message).digest()
        signature = mldsa.sign(self._kp.private_key, digest)
        return SignedMessage(signature=signature, message=message, key_id=self._kp.key_id)

    def sign_raw(self, data: bytes) -> bytes:
        """Sign and return only the signature bytes (used for transcript signing)."""
        digest = hashlib.sha3_256(data).digest()
        return mldsa.sign(self._kp.private_key, digest)

    @staticmethod
    def verify_raw(message: bytes, signature: bytes, public_key: bytes) -> bool:
        """
        Verify a signature against a public key.
        Returns True if valid, False otherwise (never raises).
        """
        try:
            digest = hashlib.sha3_256(message).digest()
            return bool(mldsa.verify(public_key, digest, signature))
        except Exception:
            return False

    @staticmethod
    def verify(signed: SignedMessage, trusted_pubkeys: dict) -> bool:
        """Verify a SignedMessage against a dict of {key_id: public_key}."""
        pubkey = trusted_pubkeys.get(signed.key_id)
        if pubkey is None:
            return False
        return MLDSASigner.verify_raw(signed.message, signed.signature, pubkey)


@dataclass
class NodeIdentity:
    """
    Lightweight self-signed identity certificate.

    Wire format:
        [2  bytes] node_id length
        [N  bytes] node_id (UTF-8)
        [1952 b  ] ML-DSA-65 public key
        [32 bytes] key_id (SHA3-256 fingerprint)
        [4  bytes] timestamp (uint32 BE)
        [2  bytes] signature length
        [M  bytes] self-signature over all preceding fields
    """
    node_id:    str
    public_key: bytes
    key_id:     bytes
    timestamp:  int
    signature:  bytes

    @classmethod
    def create(cls, node_id: str, signer: "MLDSASigner") -> "NodeIdentity":
        ts      = int(time.time())
        payload = (
            node_id.encode()
            + signer.public_key
            + signer.key_id
            + struct.pack(">I", ts)
        )
        sig = signer.sign_raw(payload)
        return cls(
            node_id=node_id, public_key=signer.public_key,
            key_id=signer.key_id, timestamp=ts, signature=sig,
        )

    def _payload(self) -> bytes:
        return (
            self.node_id.encode()
            + self.public_key
            + self.key_id
            + struct.pack(">I", self.timestamp)
        )

    def verify_self(self) -> bool:
        return MLDSASigner.verify_raw(self._payload(), self.signature, self.public_key)

    def serialize(self) -> bytes:
        nb = self.node_id.encode()
        return (
            struct.pack(">H", len(nb)) + nb
            + self.public_key
            + self.key_id
            + struct.pack(">I", self.timestamp)
            + struct.pack(">H", len(self.signature))
            + self.signature
        )

    @classmethod
    def deserialize(cls, data: bytes) -> "NodeIdentity":
        off    = 0
        nid_l  = struct.unpack(">H", data[off:off+2])[0]; off += 2
        nid    = data[off:off+nid_l].decode();             off += nid_l
        pk     = data[off:off+PK_SIZE];                    off += PK_SIZE
        kid    = data[off:off+32];                         off += 32
        ts     = struct.unpack(">I", data[off:off+4])[0]; off += 4
        sig_l  = struct.unpack(">H", data[off:off+2])[0]; off += 2
        sig    = data[off:off+sig_l]
        return cls(node_id=nid, public_key=pk, key_id=kid, timestamp=ts, signature=sig)
