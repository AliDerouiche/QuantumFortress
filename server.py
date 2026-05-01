"""
HybridShield — transport/server.py
Async TCP server with hybrid PQC handshake + encrypted channel.
"""

import asyncio
import struct
import logging

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.signature import MLDSASigner
from core.cipher import EncryptedMessage, CipherAlgo, HybridCipher
from protocol.handshake import ResponderHandshake, ClientHello, ServerHello, Finished, Session

log = logging.getLogger("hybridshield.server")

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
    """Authenticated + encrypted channel over a TCP connection."""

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


class HybridServer:
    """
    Async TCP server with hybrid PQC (X25519 + ML-KEM-768 + ML-DSA-65) handshake.

    Usage:
        server = HybridServer(port=9443, node_id="server-alpha")
        await server.start()
    """

    def __init__(
        self,
        host:      str = "127.0.0.1",
        port:      int = 9443,
        node_id:   str = "server",
        signer:    MLDSASigner | None = None,
        on_message = None,
        on_connect = None,
    ):
        self.host       = host
        self.port       = port
        self.node_id    = node_id
        self.signer     = signer or MLDSASigner.generate()
        self.on_message = on_message
        self.on_connect = on_connect
        self._server    = None
        self.sessions: dict[str, SecureConnection] = {}

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self.port
        )
        addr = self._server.sockets[0].getsockname()
        log.info(f"Listening on {addr[0]}:{addr[1]} | id={self.node_id} | key={self.signer.key_id_hex[:16]}...")
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_client(self, reader, writer) -> None:
        peer = writer.get_extra_info("peername")
        log.info(f"Connection from {peer}")
        try:
            conn = await self._handshake(reader, writer)
        except Exception as e:
            log.warning(f"Handshake failed ({peer}): {e}")
            writer.close()
            return

        log.info(f"Session [{conn.session_id[:12]}...] with {conn.peer_id} | {conn.cipher_algo}")
        self.sessions[conn.session_id] = conn

        if self.on_connect:
            await self.on_connect(conn)

        try:
            await self._recv_loop(conn)
        except (asyncio.IncompleteReadError, ConnectionResetError):
            log.info(f"Client {conn.peer_id} disconnected")
        except Exception as e:
            log.error(f"Error [{conn.peer_id}]: {e}")
        finally:
            self.sessions.pop(conn.session_id, None)
            await conn.close()

    async def _handshake(self, reader, writer) -> SecureConnection:
        hs = ResponderHandshake(self.signer, self.node_id)

        raw_ch = await recv_frame(reader)
        ch     = ClientHello.deserialize(raw_ch)
        sh, session = hs.process_client_hello(ch)
        await send_frame(writer, sh.serialize())

        raw_fin = await recv_frame(reader)
        fin     = Finished.deserialize(raw_fin)
        if not hs.verify_finished(fin, session):
            raise ValueError("Finished MAC invalid")

        # Send server Finished
        import hmac as hmac_mod, hashlib
        srv_mac = hs._transcript.hmac(session.mac_key)
        await send_frame(writer, Finished(mac=srv_mac).serialize())

        return SecureConnection(reader, writer, session)

    async def _recv_loop(self, conn: SecureConnection) -> None:
        while True:
            data = await conn.recv()
            if self.on_message:
                await self.on_message(conn, data)
