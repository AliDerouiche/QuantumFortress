"""
HybridShield — transport/client.py
Async TCP client with hybrid PQC handshake + encrypted channel.
"""

import asyncio
import struct
import logging

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.signature import MLDSASigner
from core.cipher import EncryptedMessage, CipherAlgo
from protocol.handshake import InitiatorHandshake, ClientHello, ServerHello, Finished, Session

log = logging.getLogger("hybridshield.client")

FRAME_HEADER = 4
MAX_MSG_SIZE = 64 * 1024


async def recv_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(FRAME_HEADER)
    length = struct.unpack(">I", header)[0]
    if length > MAX_MSG_SIZE:
        raise ValueError(f"Frame too large: {length}")
    return await reader.readexactly(length)


async def send_frame(writer: asyncio.StreamWriter, data: bytes) -> None:
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()


class SecureConnection:
    """Client-side encrypted channel (same interface as server-side)."""

    def __init__(self, reader, writer, session: Session):
        self._reader       = reader
        self._writer       = writer
        self._session      = session
        self._send_cipher  = session.make_cipher()
        self._recv_counter = -1
        self.peer_id       = session.peer_identity.node_id

    @property
    def session_id(self) -> str:
        return self._session.session_id_hex

    @property
    def cipher_algo(self) -> str:
        return self._session.cipher_algo.value

    async def send(self, plaintext: bytes) -> None:
        aad = self._session.session_id
        msg = self._send_cipher.encrypt(plaintext, aad=aad)
        await send_frame(self._writer, msg.serialize())

    async def recv(self) -> bytes:
        raw = await recv_frame(self._reader)
        msg = EncryptedMessage.deserialize(raw)
        if msg.counter <= self._recv_counter:
            raise ValueError(f"Replay detected: counter {msg.counter}")
        self._recv_counter = msg.counter
        aad = self._session.session_id
        if self._session.cipher_algo == CipherAlgo.AES_256_GCM:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            c = AESGCM(self._session.enc_key)
        else:
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
            c = ChaCha20Poly1305(self._session.enc_key)
        return c.decrypt(msg.nonce, msg.ciphertext, aad)

    async def close(self) -> None:
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass


class HybridClient:
    """
    Async TCP client with hybrid PQC handshake.

    Usage:
        client = HybridClient(node_id="alice")
        conn   = await client.connect("127.0.0.1", 9443)
        await conn.send(b"Hello, secure world!")
        reply  = await conn.recv()
    """

    def __init__(self, node_id: str = "client", signer: MLDSASigner | None = None):
        self.node_id = node_id
        self.signer  = signer or MLDSASigner.generate()

    async def connect(self, host: str, port: int) -> SecureConnection:
        """
        Connect to a HybridServer and perform the PQC handshake.
        Returns a SecureConnection ready for encrypted messaging.
        """
        reader, writer = await asyncio.open_connection(host, port)
        log.info(f"TCP connected to {host}:{port}")

        try:
            conn = await self._handshake(reader, writer)
        except Exception as e:
            writer.close()
            raise RuntimeError(f"Handshake failed: {e}") from e

        log.info(
            f"Session [{conn.session_id[:12]}...] with {conn.peer_id} | {conn.cipher_algo}"
        )
        return conn

    async def _handshake(self, reader, writer) -> SecureConnection:
        hs = InitiatorHandshake(self.signer, self.node_id)

        # Step 1: send ClientHello
        hello = hs.create_hello()
        await send_frame(writer, hello.serialize())

        # Step 2: receive and process ServerHello
        raw_sh = await recv_frame(reader)
        sh     = ServerHello.deserialize(raw_sh)
        finished, session = hs.process_server_hello(sh, trusted_pubkeys={})

        # Step 3: send Finished
        await send_frame(writer, finished.serialize())

        # Step 4: receive server Finished (mutual auth confirmation)
        raw_srv_fin = await recv_frame(reader)
        srv_fin     = Finished.deserialize(raw_srv_fin)
        # Verify server Finished MAC
        expected_mac = hs._transcript.hmac(session.mac_key)
        import hmac as hmac_mod
        if not hmac_mod.compare_digest(srv_fin.mac, expected_mac):
            raise ValueError("Server Finished MAC invalid — possible MITM")

        return SecureConnection(reader, writer, session)
