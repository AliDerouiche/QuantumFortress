"""
HybridShield — protocol/handshake.py
Hybrid PQC handshake protocol inspired by TLS 1.3.

Flow:
    Initiator                           Responder
    ─────────                           ─────────
    ClientHello  ──────────────────►
                                        ServerHello
                 ◄──────────────────
    Finished     ──────────────────►
                                        Finished
                 ◄──────────────────
    ══ Secure channel established ══

ClientHello contains:
    - Initiator's hybrid public key (X25519 + ML-KEM-768)
    - Initiator's ML-DSA-65 identity (NodeIdentity)
    - Supported cipher suites
    - Random nonce (32 bytes, anti-replay)
    - Protocol version

ServerHello contains:
    - Responder's hybrid public key
    - Responder's ML-DSA-65 identity
    - KEM ciphertext (encapsulated shared secret)
    - Chosen cipher suite
    - Random nonce
    - Signature over transcript hash

Finished:
    - HMAC-SHA3-256 over full handshake transcript
    - Confirms key derivation success on both sides
"""

import os
import time
import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from enum import Enum

try:
    from ..core.kem import HybridKEM, HybridKeyPair, HybridPublicKey
    from ..core.kdf import derive_session_keys, hkdf
    from ..core.cipher import HybridCipher, CipherAlgo
    from ..core.signature import MLDSASigner, NodeIdentity
except ImportError:
    import sys, os
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from core.kem import HybridKEM, HybridKeyPair, HybridPublicKey
    from core.kdf import derive_session_keys, hkdf
    from core.cipher import HybridCipher, CipherAlgo
    from core.signature import MLDSASigner, NodeIdentity


def hkdf_sid(shared_secret: bytes, transcript_hash: bytes) -> bytes:
    """Derive a deterministic 16-byte session ID from shared_secret + transcript."""
    return hkdf(
        ikm=shared_secret,
        length=16,
        salt=transcript_hash,
        info=b"HybridShield-session-id",
        digest="sha3_256",
    )


# ─────────────────────────────────────────────
# Protocol constants
# ─────────────────────────────────────────────

PROTOCOL_VERSION  = 0x01
MAGIC             = b"HYB1"          # 4-byte magic for framing
NONCE_LEN         = 32
MAX_HANDSHAKE_AGE = 30               # seconds — replay window


class CipherSuite(Enum):
    """Supported cipher suites (KEM + Cipher + Signature)."""
    MLKEM768_AES256GCM_MLDSA65       = 0x01
    MLKEM768_CHACHA20POLY_MLDSA65    = 0x02


class HandshakeState(Enum):
    IDLE        = "idle"
    SENT_HELLO  = "sent_hello"
    RECV_HELLO  = "recv_hello"
    ESTABLISHED = "established"
    FAILED      = "failed"


# ─────────────────────────────────────────────
# Message types
# ─────────────────────────────────────────────

class MsgType(Enum):
    CLIENT_HELLO  = 0x01
    SERVER_HELLO  = 0x02
    FINISHED      = 0x03
    ALERT         = 0xFF


@dataclass
class ClientHello:
    """
    First message from initiator to responder.

    Fields:
        version         : Protocol version (1 byte)
        timestamp       : Unix timestamp (4 bytes) — anti-replay
        client_nonce    : 32-byte random nonce
        hybrid_pub      : Initiator hybrid public key (32 + 1184 = 1216 bytes)
        identity        : Serialized NodeIdentity (self-signed ML-DSA-65 cert)
        cipher_suites   : List of supported CipherSuite values
    """
    version:       int
    timestamp:     int
    client_nonce:  bytes
    hybrid_pub:    HybridPublicKey
    identity:      NodeIdentity
    cipher_suites: list[CipherSuite]

    @classmethod
    def create(
        cls,
        hybrid_keypair: HybridKeyPair,
        signer:         MLDSASigner,
        node_id:        str,
    ) -> "ClientHello":
        identity = NodeIdentity.create(node_id, signer)
        return cls(
            version=PROTOCOL_VERSION,
            timestamp=int(time.time()),
            client_nonce=os.urandom(NONCE_LEN),
            hybrid_pub=hybrid_keypair.public_key,
            identity=identity,
            cipher_suites=[
                CipherSuite.MLKEM768_AES256GCM_MLDSA65,
                CipherSuite.MLKEM768_CHACHA20POLY_MLDSA65,
            ],
        )

    def serialize(self) -> bytes:
        id_bytes  = self.identity.serialize()
        pub_bytes = self.hybrid_pub.serialize()
        cs_bytes  = bytes([cs.value for cs in self.cipher_suites])

        return (
            MAGIC
            + struct.pack(">B", MsgType.CLIENT_HELLO.value)
            + struct.pack(">B", self.version)
            + struct.pack(">I", self.timestamp)
            + self.client_nonce
            + pub_bytes
            + struct.pack(">H", len(id_bytes))
            + id_bytes
            + struct.pack(">B", len(cs_bytes))
            + cs_bytes
        )

    @classmethod
    def deserialize(cls, data: bytes) -> "ClientHello":
        if data[:4] != MAGIC:
            raise ValueError("Invalid magic bytes")
        if data[4] != MsgType.CLIENT_HELLO.value:
            raise ValueError("Not a ClientHello message")

        offset  = 5
        version = data[offset]; offset += 1
        ts      = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        nonce   = data[offset:offset+NONCE_LEN]; offset += NONCE_LEN

        pub_len    = 32 + 1184
        hybrid_pub = HybridPublicKey.deserialize(data[offset:offset+pub_len])
        offset    += pub_len

        id_len   = struct.unpack(">H", data[offset:offset+2])[0]; offset += 2
        identity = NodeIdentity.deserialize(data[offset:offset+id_len])
        offset  += id_len

        cs_count      = data[offset]; offset += 1
        cipher_suites = [CipherSuite(data[offset+i]) for i in range(cs_count)]

        return cls(
            version=version,
            timestamp=ts,
            client_nonce=nonce,
            hybrid_pub=hybrid_pub,
            identity=identity,
            cipher_suites=cipher_suites,
        )


@dataclass
class ServerHello:
    """
    Responder's reply: contains encapsulated shared secret + signature.

    Fields:
        version         : Protocol version
        timestamp       : Unix timestamp
        server_nonce    : 32-byte random nonce
        hybrid_pub      : Responder's hybrid public key
        kem_ciphertext  : ML-KEM + X25519 encapsulated secret (1120 bytes)
        identity        : Responder NodeIdentity
        chosen_suite    : Selected CipherSuite
        transcript_sig  : ML-DSA-65 signature over handshake transcript
    """
    version:        int
    timestamp:      int
    server_nonce:   bytes
    hybrid_pub:     HybridPublicKey
    kem_ciphertext: bytes
    identity:       NodeIdentity
    chosen_suite:   CipherSuite
    transcript_sig: bytes

    def serialize(self) -> bytes:
        id_bytes  = self.identity.serialize()
        pub_bytes = self.hybrid_pub.serialize()

        return (
            MAGIC
            + struct.pack(">B", MsgType.SERVER_HELLO.value)
            + struct.pack(">B", self.version)
            + struct.pack(">I", self.timestamp)
            + self.server_nonce
            + pub_bytes
            + self.kem_ciphertext           # fixed 1120 bytes
            + struct.pack(">H", len(id_bytes))
            + id_bytes
            + struct.pack(">B", self.chosen_suite.value)
            + struct.pack(">H", len(self.transcript_sig))
            + self.transcript_sig
        )

    @classmethod
    def deserialize(cls, data: bytes) -> "ServerHello":
        if data[:4] != MAGIC:
            raise ValueError("Invalid magic bytes")
        if data[4] != MsgType.SERVER_HELLO.value:
            raise ValueError("Not a ServerHello message")

        offset   = 5
        version  = data[offset]; offset += 1
        ts       = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        s_nonce  = data[offset:offset+NONCE_LEN]; offset += NONCE_LEN

        pub_len    = 32 + 1184
        hybrid_pub = HybridPublicKey.deserialize(data[offset:offset+pub_len])
        offset    += pub_len

        kem_ct  = data[offset:offset+1120]; offset += 1120

        id_len   = struct.unpack(">H", data[offset:offset+2])[0]; offset += 2
        identity = NodeIdentity.deserialize(data[offset:offset+id_len])
        offset  += id_len

        suite        = CipherSuite(data[offset]); offset += 1
        sig_len      = struct.unpack(">H", data[offset:offset+2])[0]; offset += 2
        transcript_sig = data[offset:offset+sig_len]

        return cls(
            version=version,
            timestamp=ts,
            server_nonce=s_nonce,
            hybrid_pub=hybrid_pub,
            kem_ciphertext=kem_ct,
            identity=identity,
            chosen_suite=suite,
            transcript_sig=transcript_sig,
        )


@dataclass
class Finished:
    """
    Final handshake message — confirms key derivation on both sides.

    Contains HMAC-SHA3-256(mac_key, transcript_hash)
    """
    mac: bytes   # 32 bytes

    def serialize(self) -> bytes:
        return MAGIC + struct.pack(">B", MsgType.FINISHED.value) + self.mac

    @classmethod
    def deserialize(cls, data: bytes) -> "Finished":
        if data[:4] != MAGIC:
            raise ValueError("Invalid magic bytes")
        if data[4] != MsgType.FINISHED.value:
            raise ValueError("Not a Finished message")
        return cls(mac=data[5:37])


# ─────────────────────────────────────────────
# Handshake transcript
# ─────────────────────────────────────────────

class Transcript:
    """Accumulates all handshake messages for transcript hashing."""

    def __init__(self):
        self._data = b""

    def add(self, msg: bytes) -> None:
        self._data += msg

    def hash(self) -> bytes:
        """SHA3-256 digest of all accumulated messages."""
        return hashlib.sha3_256(self._data).digest()

    def hmac(self, key: bytes) -> bytes:
        """HMAC-SHA3-256 over transcript with given key."""
        return hmac.new(key, self._data, hashlib.sha3_256).digest()


# ─────────────────────────────────────────────
# Session — result of a successful handshake
# ─────────────────────────────────────────────

@dataclass
class Session:
    """Holds all cryptographic material for an established session."""
    session_id:     bytes          # 16-byte random session identifier
    enc_key:        bytes          # 32-byte AES/ChaCha key
    mac_key:        bytes          # 32-byte MAC key
    iv_seed:        bytes          # 12-byte nonce seed
    cipher_algo:    CipherAlgo
    peer_identity:  NodeIdentity
    established_at: float = field(default_factory=time.time)

    def make_cipher(self) -> HybridCipher:
        """Instantiate a HybridCipher ready for encrypt/decrypt."""
        return HybridCipher(self.enc_key, self.iv_seed, self.cipher_algo)

    @property
    def session_id_hex(self) -> str:
        return self.session_id.hex()


# ─────────────────────────────────────────────
# Initiator handshake
# ─────────────────────────────────────────────

class InitiatorHandshake:
    """
    Client-side handshake state machine.

    Usage:
        hs     = InitiatorHandshake(signer, node_id="alice")
        hello  = hs.create_hello()
        send(hello.serialize())

        server_data = recv()
        server_hello = ServerHello.deserialize(server_data)
        finished, session = hs.process_server_hello(server_hello, trusted_pubkeys)
        send(finished.serialize())
    """

    def __init__(self, signer: MLDSASigner, node_id: str):
        self._signer     = signer
        self._node_id    = node_id
        self._keypair    = HybridKEM.generate_keypair()
        self._transcript = Transcript()
        self._state      = HandshakeState.IDLE
        self._hello:  ClientHello | None = None

    def create_hello(self) -> ClientHello:
        hello        = ClientHello.create(self._keypair, self._signer, self._node_id)
        raw          = hello.serialize()
        self._transcript.add(raw)
        self._hello  = hello
        self._state  = HandshakeState.SENT_HELLO
        return hello

    def process_server_hello(
        self,
        server_hello:    ServerHello,
        trusted_pubkeys: dict[bytes, bytes],
    ) -> tuple["Finished", Session]:
        """
        Process ServerHello: verify identity, decapsulate KEM, derive keys.

        Returns:
            (Finished message to send, established Session)

        Raises:
            ValueError  : On protocol error or authentication failure
        """
        if self._state != HandshakeState.SENT_HELLO:
            raise ValueError(f"Unexpected state: {self._state}")

        # ── 1. Anti-replay: timestamp check ──
        age = abs(time.time() - server_hello.timestamp)
        if age > MAX_HANDSHAKE_AGE:
            raise ValueError(f"ServerHello timestamp too old ({age:.1f}s)")

        # ── 2. Verify server identity (self-signed cert) ──
        if not server_hello.identity.verify_self():
            raise ValueError("Server identity self-signature invalid")

        # ── 3. Verify transcript signature ──
        raw_server = server_hello.serialize()
        # Transcript at time of signing = ClientHello ‖ ServerHello (minus sig)
        # We verify the sig over transcript_hash at that point
        transcript_hash = self._transcript.hash()
        sig_valid = MLDSASigner.verify_raw(
            message=transcript_hash,
            signature=server_hello.transcript_sig,
            public_key=server_hello.identity.public_key,
        )
        if not sig_valid:
            raise ValueError("Server transcript signature verification failed")

        self._transcript.add(raw_server)

        # ── 4. Decapsulate KEM → hybrid shared secret ──
        shared_secret = HybridKEM.decapsulate(
            keypair=self._keypair,
            ciphertext=server_hello.kem_ciphertext,
        )

        # ── 5. Derive session keys ──
        # session_id derived deterministically → same on both sides
        transcript_hash_for_sid = self._transcript.hash()
        session_id = hkdf_sid(shared_secret, transcript_hash_for_sid)
        keys       = derive_session_keys(shared_secret, session_id)

        # ── 6. Select cipher algo from chosen suite ──
        algo = (
            CipherAlgo.AES_256_GCM
            if server_hello.chosen_suite == CipherSuite.MLKEM768_AES256GCM_MLDSA65
            else CipherAlgo.CHACHA20_POLY1305
        )

        session = Session(
            session_id=session_id,
            enc_key=keys["enc_key"],
            mac_key=keys["mac_key"],
            iv_seed=keys["iv_seed"],
            cipher_algo=algo,
            peer_identity=server_hello.identity,
        )

        # ── 7. Compute Finished MAC ──
        finished = Finished(mac=self._transcript.hmac(keys["mac_key"]))
        self._state = HandshakeState.ESTABLISHED

        return finished, session


# ─────────────────────────────────────────────
# Responder handshake
# ─────────────────────────────────────────────

class ResponderHandshake:
    """
    Server-side handshake state machine.

    Usage:
        hs     = ResponderHandshake(signer, node_id="bob")
        client_data  = recv()
        client_hello = ClientHello.deserialize(client_data)
        server_hello, session = hs.process_client_hello(client_hello)
        send(server_hello.serialize())

        fin_data = recv()
        finished = Finished.deserialize(fin_data)
        hs.verify_finished(finished, session)
    """

    def __init__(self, signer: MLDSASigner, node_id: str):
        self._signer     = signer
        self._node_id    = node_id
        self._keypair    = HybridKEM.generate_keypair()
        self._transcript = Transcript()
        self._state      = HandshakeState.IDLE

    def process_client_hello(
        self,
        client_hello:    ClientHello,
        trusted_pubkeys: dict[bytes, bytes] | None = None,
    ) -> tuple[ServerHello, Session]:
        """
        Process ClientHello: encapsulate KEM, derive session keys, sign transcript.

        Returns:
            (ServerHello to send, established Session)
        """
        if self._state != HandshakeState.IDLE:
            raise ValueError(f"Unexpected state: {self._state}")

        # ── 1. Anti-replay: timestamp check ──
        age = abs(time.time() - client_hello.timestamp)
        if age > MAX_HANDSHAKE_AGE:
            raise ValueError(f"ClientHello timestamp too old ({age:.1f}s)")

        # ── 2. Verify client identity ──
        if not client_hello.identity.verify_self():
            raise ValueError("Client identity self-signature invalid")

        raw_client = client_hello.serialize()
        self._transcript.add(raw_client)

        # ── 3. Encapsulate KEM → ciphertext + shared_secret ──
        result = HybridKEM.encapsulate(client_hello.hybrid_pub)

        # ── 4. Select cipher suite ──
        preferred  = CipherSuite.MLKEM768_AES256GCM_MLDSA65
        chosen     = preferred if preferred in client_hello.cipher_suites else client_hello.cipher_suites[0]
        algo       = (
            CipherAlgo.AES_256_GCM
            if chosen == CipherSuite.MLKEM768_AES256GCM_MLDSA65
            else CipherAlgo.CHACHA20_POLY1305
        )

        # ── 5. Sign transcript hash (over ClientHello only) ──
        transcript_hash = self._transcript.hash()
        transcript_sig  = self._signer.sign_raw(transcript_hash)

        # ── 6. Build ServerHello ──
        identity     = NodeIdentity.create(self._node_id, self._signer)
        server_hello = ServerHello(
            version=PROTOCOL_VERSION,
            timestamp=int(time.time()),
            server_nonce=os.urandom(NONCE_LEN),
            hybrid_pub=self._keypair.public_key,
            kem_ciphertext=result.ciphertext,
            identity=identity,
            chosen_suite=chosen,
            transcript_sig=transcript_sig,
        )

        # ── 7. Add ServerHello to transcript, THEN derive session keys ──
        # Both sides now derive session_id from hash(CH + SH)
        raw_sh = server_hello.serialize()
        self._transcript.add(raw_sh)

        transcript_hash_for_sid = self._transcript.hash()
        session_id = hkdf_sid(result.shared_secret, transcript_hash_for_sid)
        keys       = derive_session_keys(result.shared_secret, session_id)

        session = Session(
            session_id=session_id,
            enc_key=keys["enc_key"],
            mac_key=keys["mac_key"],
            iv_seed=keys["iv_seed"],
            cipher_algo=algo,
            peer_identity=client_hello.identity,
        )

        self._state = HandshakeState.RECV_HELLO

        return server_hello, session

    def verify_finished(self, finished: Finished, session: Session) -> bool:
        """
        Verify the Finished MAC from the initiator.

        Returns True if MAC is valid, False otherwise.
        """
        expected = self._transcript.hmac(session.mac_key)
        ok       = hmac.compare_digest(finished.mac, expected)
        self._state = HandshakeState.ESTABLISHED if ok else HandshakeState.FAILED
        return ok
