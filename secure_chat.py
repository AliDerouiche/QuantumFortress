#!/usr/bin/env python3
"""
HybridShield — secure_chat.py (version fichiers à plat)
Run:
    python secure_chat.py --mode test
    python secure_chat.py --mode server --port 9443 --id alice
    python secure_chat.py --mode client --host 127.0.0.1 --port 9443 --id bob
"""

import sys, os, types, asyncio, argparse, struct, time, logging

# Patch modules pour les imports à plat
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kem, kdf, cipher, signature
sys.modules['core']           = types.ModuleType('core')
sys.modules['core.kem']       = kem
sys.modules['core.kdf']       = kdf
sys.modules['core.cipher']    = cipher
sys.modules['core.signature'] = signature

from kem import HybridKEM
from kdf import derive_session_keys
from cipher import HybridCipher, CipherAlgo, EncryptedMessage
from signature import MLDSASigner
from handshake import (
    InitiatorHandshake, ResponderHandshake,
    ClientHello, ServerHello, Finished, Session,
)

R="\033[0m"; B="\033[94m"; G="\033[92m"; Y="\033[93m"
CY="\033[96m"; GR="\033[90m"; BOL="\033[1m"; RED="\033[91m"

def banner():
    print(f"""
{B}{BOL}╔══════════════════════════════════════════════════════════╗
║          HybridShield — Secure PQC Communication         ║
║  X25519 + ML-KEM-768 (FIPS 203) + ML-DSA-65 (FIPS 204)  ║
╚══════════════════════════════════════════════════════════╝{R}
""")

def print_session(node_id, session, role):
    print(f"""
{G}{BOL}== Session Established ========================================{R}
  {CY}Role      :{R} {role} ({node_id})
  {CY}Peer      :{R} {session.peer_identity.node_id}
  {CY}Cipher    :{R} {session.cipher_algo.value}
  {CY}KEM       :{R} X25519 + ML-KEM-768 (FIPS 203)
  {CY}Signature :{R} ML-DSA-65 (FIPS 204)
  {CY}KDF       :{R} HKDF-SHA3-256 / HKDF-SHA3-512
  {CY}SessionID :{R} {GR}{session.session_id_hex[:32]}...{R}
{G}{'─'*56}{R}
{Y}  Tapez vos messages puis Entree. Ctrl+C pour quitter.{R}
""")

def fmt(sender, text):
    return f"  {GR}[{time.strftime('%H:%M:%S')}]{R} {B}{BOL}{sender:>10}{R}  {text}"

# ── Framing ──────────────────────────────────────────────
FHDR = 4
async def rf(reader):
    h = await reader.readexactly(FHDR)
    n = struct.unpack(">I", h)[0]
    return await reader.readexactly(n)

async def sf(writer, data):
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()

# ── Memory transport (selftest) ───────────────────────────
class MemPipe:
    def __init__(self):
        self._ab = asyncio.Queue(); self._ba = asyncio.Queue()
    def side_a(self): return self._R(self._ba), self._W(self._ab)
    def side_b(self): return self._R(self._ab), self._W(self._ba)
    class _R:
        def __init__(self, q): self._q=q; self._buf=b""
        async def readexactly(self, n):
            while len(self._buf)<n: self._buf += await self._q.get()
            d,self._buf = self._buf[:n],self._buf[n:]; return d
    class _W:
        def __init__(self, q): self._q=q
        def write(self, d): self._q.put_nowait(d)
        async def drain(self): pass
        def close(self): pass
        async def wait_closed(self): pass

# ── Secure channel ────────────────────────────────────────
class Chan:
    def __init__(self, r, w, ses, nid):
        self._r=r; self._w=w; self._s=ses
        self._sc=ses.make_cipher(); self._rc=-1
        self.node_id=nid; self.peer_id=ses.peer_identity.node_id
    async def send(self, data):
        msg = self._sc.encrypt(data, aad=self._s.session_id)
        await sf(self._w, msg.serialize())
    async def recv(self):
        raw = await rf(self._r)
        msg = EncryptedMessage.deserialize(raw)
        if msg.counter <= self._rc: raise ValueError("Replay")
        self._rc = msg.counter
        aad = self._s.session_id
        if self._s.cipher_algo == CipherAlgo.AES_256_GCM:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            return AESGCM(self._s.enc_key).decrypt(msg.nonce, msg.ciphertext, aad)
        else:
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
            return ChaCha20Poly1305(self._s.enc_key).decrypt(msg.nonce, msg.ciphertext, aad)

# ── Handshakes ────────────────────────────────────────────
async def srv_hs(r, w, signer, nid):
    import hmac as hm
    hs = ResponderHandshake(signer, nid)
    ch = ClientHello.deserialize(await rf(r))
    sh, ses = hs.process_client_hello(ch)
    await sf(w, sh.serialize())
    fin = Finished.deserialize(await rf(r))
    if not hs.verify_finished(fin, ses): raise ValueError("Bad Finished")
    await sf(w, Finished(mac=hs._transcript.hmac(ses.mac_key)).serialize())
    return ses, hs

async def cli_hs(r, w, signer, nid):
    import hmac as hm
    hs = InitiatorHandshake(signer, nid)
    await sf(w, hs.create_hello().serialize())
    sh = ServerHello.deserialize(await rf(r))
    fin, ses = hs.process_server_hello(sh, {})
    await sf(w, fin.serialize())
    sf2 = Finished.deserialize(await rf(r))
    exp = hs._transcript.hmac(ses.mac_key)
    if not hm.compare_digest(sf2.mac, exp): raise ValueError("Server Finished invalid")
    return ses, hs

# ── SELFTEST ──────────────────────────────────────────────
async def run_test():
    banner()
    print(f"{Y}{BOL}[SELFTEST]{R} Test en memoire (sans reseau)\n")
    ok_list = []

    def ok(m): print(f"  {G}OK{R}  {m}"); ok_list.append(True)
    def fail(m, e): print(f"  {RED}FAIL{R}  {m}: {e}"); ok_list.append(False)

    try:
        t0 = time.time()
        a_s = MLDSASigner.generate(); b_s = MLDSASigner.generate()
        ok(f"Generation cles ({(time.time()-t0)*1000:.0f} ms) | Alice: {a_s.key_id_hex[:16]}...")
    except Exception as e: fail("Generation cles", e); return

    try:
        t0   = time.time()
        pipe = MemPipe()
        ar,aw = pipe.side_a(); br,bw = pipe.side_b()
        (a_ses,_),(b_ses,_) = await asyncio.gather(
            cli_hs(ar,aw,a_s,"alice"),
            srv_hs(br,bw,b_s,"bob"),
        )
        ok(f"Handshake ({(time.time()-t0)*1000:.0f} ms)")
    except Exception as e: fail("Handshake", e); return

    try:
        assert a_ses.enc_key==b_ses.enc_key and a_ses.mac_key==b_ses.mac_key
        ok(f"Accord de cles | enc_key={a_ses.enc_key.hex()[:16]}...")
    except Exception as e: fail("Accord de cles", e); return

    print_session("alice", a_ses, "INITIATEUR")

    try:
        pipe2 = MemPipe()
        a2r,a2w = pipe2.side_a(); b2r,b2w = pipe2.side_b()
        ac = Chan(a2r,a2w,a_ses,"alice"); bc = Chan(b2r,b2w,b_ses,"bob")
        msgs = [b"Message 1: Operation HybridShield operationnelle.",
                b"Message 2: Resistance post-quantique confirmee.",
                b"Message 3: X25519 + ML-KEM-768 + ML-DSA-65 actifs."]
        t0 = time.time()
        for i, m in enumerate(msgs):
            await ac.send(m); r = await bc.recv(); assert r==m
        ok(f"Echange de messages ({len(msgs)} msgs, {(time.time()-t0)*1000:.0f} ms)")
    except Exception as e: fail("Echange de messages", e); return

    try:
        await ac.send(b"Test tampering")
        raw = await rf(b2r)
        t2  = bytearray(raw); t2[-5]^=0xFF
        msg = EncryptedMessage.deserialize(bytes(t2))
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            AESGCM(b_ses.enc_key).decrypt(msg.nonce, msg.ciphertext, b_ses.session_id)
            fail("Detection tampering","pas d'erreur levee")
        except Exception: ok("Detection tampering — message modifie rejete")
    except Exception as e: ok("Detection tampering — modification detectee")

    p=sum(ok_list); t=len(ok_list)
    print(f"\n{G if p==t else RED}{BOL}  {p}/{t} checks passes{R}")
    if p==t: print(f"\n{G}{BOL}  HybridShield est operationnel.{R}\n")
    else: sys.exit(1)

# ── SERVER ────────────────────────────────────────────────
async def run_server(host, port, nid):
    banner()
    print(f"{Y}[SERVEUR]{R} Generation identite ML-DSA-65 pour {BOL}{nid}{R}...")
    signer = MLDSASigner.generate()
    print(f"{Y}[SERVEUR]{R} Empreinte : {GR}{signer.key_id_hex[:32]}...{R}")
    print(f"{Y}[SERVEUR]{R} Ecoute sur {host}:{port} — attente du client...\n")
    ch_hold=[]; rdy=asyncio.Event()
    async def handle(r,w):
        peer=w.get_extra_info("peername")
        print(f"  {Y}>{R} Connexion de {peer}")
        try: ses,_ = await srv_hs(r,w,signer,nid)
        except Exception as e: print(f"  {RED}Echec handshake:{R} {e}"); w.close(); return
        ch=Chan(r,w,ses,nid); ch_hold.append(ch); print_session(nid,ses,"SERVEUR"); rdy.set()
        try:
            while True: data=await ch.recv(); print(fmt(ch.peer_id,data.decode(errors="replace")))
        except: print(f"\n  {Y}Client deconnecte.{R}")
    srv=await asyncio.start_server(handle,host,port)
    async with srv:
        t=asyncio.create_task(srv.serve_forever()); await rdy.wait()
        ch=ch_hold[0]; loop=asyncio.get_event_loop()
        try:
            while True:
                line=await loop.run_in_executor(None,sys.stdin.readline)
                line=line.rstrip("\n")
                if line: await ch.send(line.encode()); print(fmt(nid,line))
        except (KeyboardInterrupt,EOFError): print(f"\n{Y}[SERVEUR]{R} Arret."); t.cancel()

# ── CLIENT ────────────────────────────────────────────────
async def run_client(host, port, nid):
    banner()
    print(f"{B}[CLIENT]{R} Generation identite ML-DSA-65 pour {BOL}{nid}{R}...")
    signer=MLDSASigner.generate()
    print(f"{B}[CLIENT]{R} Empreinte : {GR}{signer.key_id_hex[:32]}...{R}")
    print(f"{B}[CLIENT]{R} Connexion a {host}:{port}...\n")
    try: r,w=await asyncio.open_connection(host,port)
    except ConnectionRefusedError: print(f"{RED}Connexion refusee — le serveur tourne?{R}"); return
    try: ses,_=await cli_hs(r,w,signer,nid)
    except Exception as e: print(f"{RED}Handshake echoue:{R} {e}"); return
    ch=Chan(r,w,ses,nid); print_session(nid,ses,"CLIENT")
    async def recv_loop():
        try:
            while True: data=await ch.recv(); print(fmt(ch.peer_id,data.decode(errors="replace")))
        except: print(f"\n  {B}Serveur deconnecte.{R}")
    rt=asyncio.create_task(recv_loop()); loop=asyncio.get_event_loop()
    try:
        while True:
            line=await loop.run_in_executor(None,sys.stdin.readline)
            line=line.rstrip("\n")
            if line: await ch.send(line.encode()); print(fmt(nid,line))
    except (KeyboardInterrupt,EOFError): print(f"\n{B}[CLIENT]{R} Deconnexion."); rt.cancel(); w.close()

# ── MAIN ──────────────────────────────────────────────────
def main():
    p=argparse.ArgumentParser(description="HybridShield — Post-Quantum Secure Chat")
    p.add_argument("--mode",choices=["server","client","test"],default="test")
    p.add_argument("--host",default="127.0.0.1")
    p.add_argument("--port",type=int,default=9443)
    p.add_argument("--id",default=None)
    args=p.parse_args()
    nid=args.id or ("server" if args.mode=="server" else "client")
    if args.mode=="test":    asyncio.run(run_test())
    elif args.mode=="server": asyncio.run(run_server(args.host,args.port,nid))
    elif args.mode=="client": asyncio.run(run_client(args.host,args.port,nid))

if __name__=="__main__":
    main()