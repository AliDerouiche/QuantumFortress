# QuantumFortress

**Hybrid Post-Quantum Cryptographic Communication System**

A fully functional prototype implementing a quantum-resistant secure communication protocol combining classical and post-quantum cryptography. Built with Python using NIST-standardized algorithms.

---

## Overview

QuantumFortress implements a three-layer security architecture that remains secure against both classical and quantum adversaries. The core principle: combine classical and post-quantum primitives such that an adversary must break **both simultaneously** to compromise the system.

```
k_hybrid = HKDF-SHA3-256(k_X25519 ‖ k_ML-KEM-768)
```

If a quantum computer breaks X25519 → ML-KEM-768 (FIPS 203) holds.  
If ML-KEM-768 has an unknown weakness → X25519 holds.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  Layer 3 — Protocol (TLS 1.3-inspired hybrid handshake) │
│  ClientHello → ServerHello → Finished → Finished        │
│  Transcript hashing · Anti-replay · Forward secrecy     │
├─────────────────────────────────────────────────────────┤
│  Layer 2a — Symmetric AEAD                              │
│  AES-256-GCM (x86/AES-NI) · ChaCha20-Poly1305 (ARM)    │
│  Counter-based nonce · 128-bit auth tag · AAD           │
├─────────────────────────────────────────────────────────┤
│  Layer 2b — Post-Quantum Signatures                     │
│  ML-DSA-65 (FIPS 204) · NodeIdentity self-signed cert  │
├─────────────────────────────────────────────────────────┤
│  Layer 1 — Hybrid KEM                                   │
│  X25519 (RFC 7748) + ML-KEM-768 (FIPS 203)             │
│  HKDF-SHA3-256 fusion (RFC 5869)                        │
└─────────────────────────────────────────────────────────┘
```

### Handshake Protocol

```
Initiator (Alice)                       Responder (Bob)
─────────────────                       ───────────────
Generate HybridKeyPair
Generate ML-DSA-65 identity
ClientHello ──────────────────────────►
  hybrid_pub (X25519 + ML-KEM-768)
  NodeIdentity (ML-DSA-65 cert)
  client_nonce · cipher_suites

                                        Verify NodeIdentity
                                        Encapsulate(alice.hybrid_pub)
                                          → kem_ciphertext + shared_secret
                                        Sign transcript hash (ML-DSA-65)
                        ◄────────────── ServerHello
                                          kem_ciphertext (1120 bytes)
                                          NodeIdentity
                                          transcript_sig

Decapsulate(kem_ciphertext)
Verify transcript_sig
Derive session keys:
  session_id = HKDF(secret, hash(CH‖SH))
  enc_key, mac_key, iv_seed = HKDF-SHA3-512(secret, session_id)
Finished ─────────────────────────────►
  HMAC-SHA3-256(mac_key, transcript)

                                        Verify Finished MAC
                        ◄────────────── Finished
                                          HMAC-SHA3-256(mac_key, transcript)

══════════════ Secure Channel Established ══════════════
  AES-256-GCM or ChaCha20-Poly1305 · counter-based nonce · AAD
```

---

## Standards Compliance

| Component          | Standard          | Parameters          | Security Level |
|--------------------|-------------------|---------------------|----------------|
| ML-KEM             | NIST FIPS 203     | ML-KEM-768          | NIST Level 3   |
| ML-DSA             | NIST FIPS 204     | ML-DSA-65           | NIST Level 3   |
| X25519             | RFC 7748          | Curve25519          | 128-bit        |
| HKDF               | RFC 5869          | SHA3-256 / SHA3-512 | —              |
| AES-GCM            | NIST SP 800-38D   | AES-256, 96-bit IV  | 256-bit        |
| ChaCha20-Poly1305  | RFC 8439          | 256-bit key         | 256-bit        |

---

## Project Structure

```
hybridshield/
├── core/
│   ├── kem.py          # HybridKEM: X25519 + ML-KEM-768 + HKDF-SHA3-256
│   ├── kdf.py          # HKDF-SHA3-256/512, derive_session_keys
│   ├── cipher.py       # AES-256-GCM / ChaCha20-Poly1305 with NonceManager
│   └── signature.py    # ML-DSA-65 signing, NodeIdentity certificates
├── protocol/
│   └── handshake.py    # ClientHello, ServerHello, Finished, state machines
├── transport/
│   ├── server.py       # Async TCP server (asyncio)
│   └── client.py       # Async TCP client (asyncio)
├── demo/
│   └── secure_chat.py  # Interactive terminal chat + selftest
└── tests/
    └── test_all.py     # 28 tests — all three cryptographic layers
```

---

## Installation

```bash
# Clone the repository
git clone https://github.com/<your-username>/hybridshield.git
cd hybridshield

# Install dependencies
pip install pqcrypto cryptography

# Verify installation
python secure_chat.py --mode test
```

**Dependencies:**
- `pqcrypto` — ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204)
- `cryptography` — X25519, AES-256-GCM, ChaCha20-Poly1305, HKDF

---

## Usage

### Selftest (no network required)
```bash
python secure_chat.py --mode test
```

### Interactive Secure Chat

**Terminal 1 — Server:**
```bash
python secure_chat.py --mode server --id alice
```

**Terminal 2 — Client:**
```bash
python secure_chat.py --mode client --id bob
```

### Programmatic API

```python
import asyncio
from core.signature import MLDSASigner
from transport.server import HybridServer
from transport.client import HybridClient

# Server
async def handle(conn, data):
    print(f"[{conn.peer_id}] {data.decode()}")
    await conn.send(b"ACK")

server = HybridServer(port=9443, on_message=handle)

# Client
async def main():
    client = HybridClient(node_id="client-01")
    conn   = await client.connect("127.0.0.1", 9443)
    await conn.send(b"Hello, post-quantum world!")
    reply  = await conn.recv()
```

---

## Test Suite

```bash
python test_all.py
```

**28/28 tests** covering:
- Layer 1: HybridKEM key generation, encapsulate/decapsulate symmetry, ciphertext validity, wrong-key detection
- Layer 1b: HKDF determinism, domain separation, session key sizes
- Layer 2a: AES-256-GCM and ChaCha20-Poly1305 round-trips, tamper detection, nonce uniqueness
- Layer 2b: ML-DSA-65 sign/verify, tamper rejection, NodeIdentity serialization
- Layer 3: Full handshake, key agreement symmetry, encrypted bidirectional messaging

---

## Security Properties

| Property                  | Mechanism                                              |
|---------------------------|--------------------------------------------------------|
| Quantum resistance        | ML-KEM-768 (FIPS 203) + ML-DSA-65 (FIPS 204)         |
| Classical security        | X25519 (128-bit) + AES-256-GCM                        |
| Forward secrecy           | Ephemeral X25519 + ephemeral ML-KEM per session       |
| Mutual authentication     | ML-DSA-65 signatures + transcript MAC                 |
| Integrity                 | 128-bit AEAD auth tag + HMAC-SHA3-256 on transcript   |
| Replay protection         | Monotonic message counter + timestamp window (30s)    |
| Domain separation         | HKDF info labels per key usage context                |
| Algorithm agility         | AES-256-GCM (x86) / ChaCha20-Poly1305 (ARM) auto     |

---

## Wire Format

### Ciphertext (1120 bytes)
```
[ 0: 32] Ephemeral X25519 public key
[32:1120] ML-KEM-768 ciphertext
```

### Encrypted Message
```
[1 byte ] Cipher algorithm (0x01=AES-GCM, 0x02=ChaCha20)
[4 bytes] Message counter (uint32 BE)
[12 bytes] Nonce
[N bytes] AEAD ciphertext + 16-byte auth tag
```

---

## Comparison

| System             | KEM              | Signature    | Quantum-safe | Forward Secrecy |
|--------------------|------------------|--------------|--------------|-----------------|
| TLS 1.3 (standard) | X25519 / ECDH    | ECDSA / RSA  | ✗            | ✓               |
| TLS 1.3 + PQC      | ML-KEM only      | ML-DSA       | ✓            | ✓               |
| **HybridShield**   | **X25519 + ML-KEM-768** | **ML-DSA-65** | **✓** | **✓**        |
| Signal Protocol    | X25519           | Ed25519      | ✗            | ✓               |
| OQS-OpenSSL        | ML-KEM / HQC     | ML-DSA       | ✓            | ✓               |

HybridShield's hybrid approach follows [ETSI TR 103 619](https://www.etsi.org/technologies/quantum-safe-cryptography) and [ANSSI recommendations](https://www.ssi.gouv.fr/guide/migration-vers-la-cryptographie-post-quantique/) for transitional post-quantum migration: maintain classical security while adding post-quantum resistance.

---

## Author

**Ali** — Computer Engineering student, Cybersecurity specialization  
École Pluridisciplinaire Internationale (EPI Digital School), Sousse, Tunisia  


Research interests: Post-quantum cryptography · AI security · Quantum computing  
Publications: [ResearchGate](https://www.researchgate.net) · [Academia.edu](https://www.academia.edu)

---

## References

- [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)
- [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) — Module-Lattice-Based Digital Signature Standard (ML-DSA)
- [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748) — Elliptic Curves for Diffie-Hellman Key Agreement (X25519)
- [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869) — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) — The Transport Layer Security (TLS) Protocol Version 1.3
- [RFC 8439](https://datatracker.ietf.org/doc/html/rfc8439) — ChaCha20 and Poly1305 for IETF Protocols
