"""
HybridShield — test_all.py (version fichiers à plat)
Tous les fichiers sont dans le même dossier — pas de sous-modules.

Run:
    python test_all.py
"""

import sys
import os

# Ajouter le dossier courant au path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kem import HybridKEM, HybridPublicKey
from kdf import hkdf, derive_session_keys
from cipher import HybridCipher, CipherAlgo, EncryptedMessage
from signature import MLDSASigner, SignedMessage, NodeIdentity

# Import handshake avec patch des imports relatifs
import importlib, types

# Patch: handshake.py utilise "from core.kem import ..." → on remplace
import kem, kdf, cipher, signature
sys.modules['core'] = types.ModuleType('core')
sys.modules['core.kem'] = kem
sys.modules['core.kdf'] = kdf
sys.modules['core.cipher'] = cipher
sys.modules['core.signature'] = signature

from handshake import (
    InitiatorHandshake, ResponderHandshake,
    ClientHello, ServerHello, Finished, Session,
)

PASS = "\033[92m✓\033[0m"
FAIL = "\033[91m✗\033[0m"
HEAD = "\033[94m"
END  = "\033[0m"

results = []


def test(name):
    def decorator(fn):
        try:
            fn()
            print(f"  {PASS} {name}")
            results.append((name, True, None))
        except Exception as e:
            print(f"  {FAIL} {name}")
            print(f"      → {type(e).__name__}: {e}")
            results.append((name, False, str(e)))
        return fn
    return decorator


# ══════════════════════════════════════════════
# LAYER 1 — Hybrid KEM
# ══════════════════════════════════════════════

print(f"\n{HEAD}━━ Layer 1 : Hybrid KEM (X25519 + ML-KEM-768){END}")


@test("Key pair generation")
def _():
    kp = HybridKEM.generate_keypair()
    assert len(kp.public_key.x25519_pub) == 32
    assert len(kp.public_key.mlkem_pub)  == 1184


@test("Public key serialization / deserialization")
def _():
    kp  = HybridKEM.generate_keypair()
    raw = kp.public_key.serialize()
    assert len(raw) == 32 + 1184
    rec = HybridPublicKey.deserialize(raw)
    assert rec.x25519_pub == kp.public_key.x25519_pub
    assert rec.mlkem_pub  == kp.public_key.mlkem_pub


@test("Encapsulate / decapsulate — shared secrets match")
def _():
    kp     = HybridKEM.generate_keypair()
    result = HybridKEM.encapsulate(kp.public_key)
    rec    = HybridKEM.decapsulate(kp, result.ciphertext)
    assert result.shared_secret == rec


@test("Ciphertext length is exactly 1120 bytes")
def _():
    kp     = HybridKEM.generate_keypair()
    result = HybridKEM.encapsulate(kp.public_key)
    assert len(result.ciphertext) == 1120


@test("Shared secret is 32 bytes")
def _():
    kp     = HybridKEM.generate_keypair()
    result = HybridKEM.encapsulate(kp.public_key)
    assert len(result.shared_secret) == 32


@test("Different key pairs → different shared secrets")
def _():
    kp1 = HybridKEM.generate_keypair()
    kp2 = HybridKEM.generate_keypair()
    r1  = HybridKEM.encapsulate(kp1.public_key)
    r2  = HybridKEM.encapsulate(kp2.public_key)
    assert r1.shared_secret != r2.shared_secret


@test("Wrong key pair → different secret")
def _():
    kp1    = HybridKEM.generate_keypair()
    kp2    = HybridKEM.generate_keypair()
    result = HybridKEM.encapsulate(kp1.public_key)
    wrong  = HybridKEM.decapsulate(kp2, result.ciphertext)
    assert result.shared_secret != wrong


@test("Invalid ciphertext length raises ValueError")
def _():
    kp = HybridKEM.generate_keypair()
    try:
        HybridKEM.decapsulate(kp, b"\x00" * 100)
        assert False
    except ValueError:
        pass


# ══════════════════════════════════════════════
# LAYER 1b — HKDF
# ══════════════════════════════════════════════

print(f"\n{HEAD}━━ Layer 1b : HKDF-SHA3-256 key derivation{END}")


@test("HKDF output is 32 bytes by default")
def _():
    assert len(hkdf(b"ikm")) == 32


@test("HKDF is deterministic with same salt")
def _():
    assert hkdf(b"ikm", salt=b"s", info=b"i") == hkdf(b"ikm", salt=b"s", info=b"i")


@test("HKDF different info → different keys")
def _():
    assert hkdf(b"ikm", info=b"A") != hkdf(b"ikm", info=b"B")


@test("Session key derivation produces correct sizes")
def _():
    keys = derive_session_keys(os.urandom(32))
    assert len(keys["enc_key"]) == 32
    assert len(keys["mac_key"]) == 32
    assert len(keys["iv_seed"]) == 12


@test("Session keys differ from raw secret")
def _():
    secret = os.urandom(32)
    keys   = derive_session_keys(secret)
    assert keys["enc_key"] != secret


# ══════════════════════════════════════════════
# LAYER 2a — Symmetric AEAD
# ══════════════════════════════════════════════

print(f"\n{HEAD}━━ Layer 2a : Symmetric AEAD (AES-256-GCM / ChaCha20-Poly1305){END}")

PLAINTEXT = b"Top secret payload - CLASSIFIED"
AAD       = b"session-header-v1"


@test("AES-256-GCM encrypt / decrypt round-trip")
def _():
    c = HybridCipher(os.urandom(32), os.urandom(12), CipherAlgo.AES_256_GCM)
    assert c.decrypt(c.encrypt(PLAINTEXT, aad=AAD), aad=AAD) == PLAINTEXT


@test("ChaCha20-Poly1305 encrypt / decrypt round-trip")
def _():
    c = HybridCipher(os.urandom(32), os.urandom(12), CipherAlgo.CHACHA20_POLY1305)
    assert c.decrypt(c.encrypt(PLAINTEXT, aad=AAD), aad=AAD) == PLAINTEXT


@test("EncryptedMessage serialization / deserialization")
def _():
    c   = HybridCipher(os.urandom(32), os.urandom(12), CipherAlgo.AES_256_GCM)
    msg = c.encrypt(PLAINTEXT)
    m2  = EncryptedMessage.deserialize(msg.serialize())
    assert m2.nonce == msg.nonce and m2.ciphertext == msg.ciphertext


@test("Tampered ciphertext raises exception")
def _():
    c   = HybridCipher(os.urandom(32), os.urandom(12), CipherAlgo.AES_256_GCM)
    msg = c.encrypt(PLAINTEXT, aad=AAD)
    t   = bytearray(msg.ciphertext); t[0] ^= 0xFF; msg.ciphertext = bytes(t)
    try:
        c.decrypt(msg, aad=AAD); assert False
    except Exception:
        pass


@test("Nonce counter increments per message")
def _():
    c  = HybridCipher(os.urandom(32), os.urandom(12), CipherAlgo.AES_256_GCM)
    m1 = c.encrypt(b"msg1")
    m2 = c.encrypt(b"msg2")
    assert m1.nonce != m2.nonce


# ══════════════════════════════════════════════
# LAYER 2b — ML-DSA-65
# ══════════════════════════════════════════════

print(f"\n{HEAD}━━ Layer 2b : ML-DSA-65 post-quantum signatures{END}")


@test("Key generation")
def _():
    s = MLDSASigner.generate()
    assert len(s.public_key) == 1952 and len(s.key_id) == 32


@test("Sign and verify round-trip")
def _():
    s      = MLDSASigner.generate()
    signed = s.sign(b"test message")
    assert MLDSASigner.verify_raw(b"test message", signed.signature, s.public_key)


@test("Tampered message fails verification")
def _():
    s      = MLDSASigner.generate()
    signed = s.sign(b"original")
    assert not MLDSASigner.verify_raw(b"tampered", signed.signature, s.public_key)


@test("Wrong public key fails verification")
def _():
    a = MLDSASigner.generate(); b = MLDSASigner.generate()
    signed = a.sign(b"message")
    assert not MLDSASigner.verify_raw(b"message", signed.signature, b.public_key)


@test("SignedMessage serialization round-trip")
def _():
    s      = MLDSASigner.generate()
    signed = s.sign(b"payload")
    rec    = SignedMessage.deserialize(signed.serialize())
    assert rec.message == b"payload" and rec.signature == signed.signature


@test("NodeIdentity creation and self-verification")
def _():
    s    = MLDSASigner.generate()
    nid  = NodeIdentity.create("node-01", s)
    assert nid.verify_self() and nid.node_id == "node-01"


@test("NodeIdentity serialization round-trip")
def _():
    s   = MLDSASigner.generate()
    nid = NodeIdentity.create("node-alpha", s)
    rec = NodeIdentity.deserialize(nid.serialize())
    assert rec.node_id == nid.node_id and rec.verify_self()


# ══════════════════════════════════════════════
# LAYER 3 — Full handshake
# ══════════════════════════════════════════════

print(f"\n{HEAD}━━ Layer 3 : Full hybrid PQC handshake{END}")


def do_handshake():
    a_s = MLDSASigner.generate()
    b_s = MLDSASigner.generate()
    ini = InitiatorHandshake(a_s, "alice")
    res = ResponderHandshake(b_s, "bob")
    ch  = ini.create_hello()
    sh, bob_ses = res.process_client_hello(ClientHello.deserialize(ch.serialize()))
    fin, ali_ses = ini.process_server_hello(ServerHello.deserialize(sh.serialize()), {})
    ok = res.verify_finished(Finished.deserialize(fin.serialize()), bob_ses)
    return ali_ses, bob_ses, ok


@test("Complete handshake — initiator + responder")
def _():
    _, _, ok = do_handshake()
    assert ok


@test("Both sides derive identical session keys")
def _():
    a, b, _ = do_handshake()
    assert a.enc_key == b.enc_key
    assert a.mac_key == b.mac_key
    assert a.iv_seed == b.iv_seed


@test("Established session can encrypt/decrypt bidirectionally")
def _():
    a, b, _ = do_handshake()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    payload = b"Secure message over hybrid PQC channel"
    enc = a.make_cipher().encrypt(payload, aad=a.session_id)
    dec = AESGCM(b.enc_key).decrypt(enc.nonce, enc.ciphertext, b.session_id)
    assert dec == payload


# ══════════════════════════════════════════════
# Summary
# ══════════════════════════════════════════════

total  = len(results)
passed = sum(1 for _, ok, _ in results if ok)
failed = total - passed

print(f"\n{'━'*50}")
print(f"  Results : {passed}/{total} passed", end="")
if failed:
    print(f"  |  {failed} FAILED")
    for name, ok, err in results:
        if not ok:
            print(f"    ✗ {name}: {err}")
else:
    print(f"  — all tests passed {PASS}")
print(f"{'━'*50}\n")

sys.exit(0 if failed == 0 else 1)