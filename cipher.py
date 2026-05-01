"""
HybridShield — core/cipher.py
Symmetric encryption layer: AES-256-GCM (primary) + ChaCha20-Poly1305 (fallback)

Auto-selects based on platform:
  - AES-256-GCM       : Intel/AMD with AES-NI hardware acceleration
  - ChaCha20-Poly1305 : ARM / embedded systems without AES hardware

Both provide 256-bit key, 128-bit authentication tag, authenticated encryption (AEAD).
"""

import os
import platform
import struct
from dataclasses import dataclass
from enum import Enum

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.exceptions import InvalidTag


# ─────────────────────────────────────────────
# Cipher selection
# ─────────────────────────────────────────────

class CipherAlgo(Enum):
    AES_256_GCM       = "AES-256-GCM"
    CHACHA20_POLY1305 = "ChaCha20-Poly1305"


def select_cipher() -> CipherAlgo:
    """
    Auto-select cipher based on platform.

    Returns AES-256-GCM on x86/x86_64 (AES-NI available),
    ChaCha20-Poly1305 on ARM / other architectures.
    """
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "i386", "i686"):
        return CipherAlgo.AES_256_GCM
    return CipherAlgo.CHACHA20_POLY1305


# ─────────────────────────────────────────────
# Nonce management — counter-based
# ─────────────────────────────────────────────

class NonceManager:
    """
    Deterministic 96-bit nonce using (iv_seed XOR counter) strategy.

    Prevents nonce reuse: each message increments the counter.
    Max messages per session: 2^32 - 1 (≈ 4 billion).

    iv_seed: 12 bytes derived from session KDF
    counter : 32-bit big-endian integer appended to 8-byte random prefix
    """

    MAX_COUNTER = 0xFFFF_FFFF   # 2^32 - 1

    def __init__(self, iv_seed: bytes):
        if len(iv_seed) != 12:
            raise ValueError("iv_seed must be exactly 12 bytes")
        self._seed    = iv_seed
        self._counter = 0

    def next_nonce(self) -> bytes:
        """Generate next nonce. Raises RuntimeError if counter exhausted."""
        if self._counter >= self.MAX_COUNTER:
            raise RuntimeError(
                "Nonce counter exhausted — rotate session keys immediately."
            )
        # nonce = seed[0:8] ‖ (seed[8:12] XOR counter_bytes)
        prefix       = self._seed[:8]
        seed_suffix  = self._seed[8:12]
        counter_bytes = struct.pack(">I", self._counter)
        suffix       = bytes(a ^ b for a, b in zip(seed_suffix, counter_bytes))

        self._counter += 1
        return prefix + suffix

    @property
    def counter(self) -> int:
        return self._counter


# ─────────────────────────────────────────────
# Encrypted message format
# ─────────────────────────────────────────────

@dataclass
class EncryptedMessage:
    """
    Wire format for an encrypted message.

    Layout (binary):
        [1 byte  ] cipher algo (0x01 = AES-GCM, 0x02 = ChaCha20)
        [4 bytes ] counter (big-endian uint32)
        [12 bytes] nonce
        [N bytes ] ciphertext (plaintext length + 16 bytes auth tag)
    """
    algo:       CipherAlgo
    counter:    int
    nonce:      bytes
    ciphertext: bytes

    HEADER_LEN = 1 + 4 + 12   # 17 bytes

    _ALGO_MAP = {
        CipherAlgo.AES_256_GCM:       0x01,
        CipherAlgo.CHACHA20_POLY1305: 0x02,
    }
    _ALGO_RMAP = {v: k for k, v in _ALGO_MAP.items()}

    def serialize(self) -> bytes:
        algo_byte = self._ALGO_MAP[self.algo]
        header    = (
            struct.pack(">B", algo_byte)
            + struct.pack(">I", self.counter)
            + self.nonce
        )
        return header + self.ciphertext

    @classmethod
    def deserialize(cls, data: bytes) -> "EncryptedMessage":
        if len(data) < cls.HEADER_LEN + 16:
            raise ValueError("Message too short to be a valid EncryptedMessage")

        algo_byte  = data[0]
        counter    = struct.unpack(">I", data[1:5])[0]
        nonce      = data[5:17]
        ciphertext = data[17:]

        if algo_byte not in cls._ALGO_RMAP:
            raise ValueError(f"Unknown cipher algorithm byte: 0x{algo_byte:02x}")

        return cls(
            algo=cls._ALGO_RMAP[algo_byte],
            counter=counter,
            nonce=nonce,
            ciphertext=ciphertext,
        )


# ─────────────────────────────────────────────
# HybridCipher — main encryption/decryption class
# ─────────────────────────────────────────────

class HybridCipher:
    """
    AEAD encryption using AES-256-GCM or ChaCha20-Poly1305.

    Instantiate with session keys from core.kdf.derive_session_keys().

    Example:
        keys   = derive_session_keys(hybrid_secret)
        cipher = HybridCipher(keys["enc_key"], keys["iv_seed"])
        msg    = cipher.encrypt(b"secret payload", aad=b"header")
        plain  = cipher.decrypt(msg, aad=b"header")
    """

    def __init__(
        self,
        enc_key:  bytes,
        iv_seed:  bytes,
        algo:     CipherAlgo | None = None,
    ):
        """
        Args:
            enc_key : 32-byte encryption key
            iv_seed : 12-byte nonce seed from session KDF
            algo    : Force a specific cipher; auto-detected if None
        """
        if len(enc_key) != 32:
            raise ValueError("enc_key must be 32 bytes")

        self._algo  = algo or select_cipher()
        self._nonce = NonceManager(iv_seed)

        if self._algo == CipherAlgo.AES_256_GCM:
            self._cipher = AESGCM(enc_key)
        else:
            self._cipher = ChaCha20Poly1305(enc_key)

    @property
    def algo(self) -> CipherAlgo:
        return self._algo

    def encrypt(
        self,
        plaintext: bytes,
        aad:       bytes | None = None,
    ) -> EncryptedMessage:
        """
        Encrypt plaintext with AEAD authentication.

        Args:
            plaintext : Data to encrypt
            aad       : Additional Authenticated Data (authenticated, not encrypted)
                        Typically: session_id, message counter, protocol version

        Returns:
            EncryptedMessage ready for serialization and transmission
        """
        nonce      = self._nonce.next_nonce()
        counter    = self._nonce.counter - 1
        ciphertext = self._cipher.encrypt(nonce, plaintext, aad)

        return EncryptedMessage(
            algo=self._algo,
            counter=counter,
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def decrypt(
        self,
        message: EncryptedMessage,
        aad:     bytes | None = None,
    ) -> bytes:
        """
        Decrypt and verify an EncryptedMessage.

        Args:
            message : EncryptedMessage from the sender
            aad     : Must match the AAD used during encryption

        Returns:
            Decrypted plaintext

        Raises:
            InvalidTag      : If authentication tag verification fails (tampering)
            ValueError      : If cipher algorithm mismatch
        """
        if message.algo != self._algo:
            raise ValueError(
                f"Cipher mismatch: expected {self._algo.value}, "
                f"got {message.algo.value}"
            )

        try:
            return self._cipher.decrypt(message.nonce, message.ciphertext, aad)
        except InvalidTag:
            raise InvalidTag(
                "Authentication tag verification failed — "
                "message may have been tampered with or keys are mismatched."
            )
