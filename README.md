# TB-IBE: Threshold Blind Identity-Based Encryption

Implementation of "Threshold Blind Identity-Based Encryption with Identity Authentication" based on the research paper.

## Architecture

The implementation follows a **three-layer architecture** with strict dependency isolation:

### Layer 1: Primitives & Cryptography
- **pairing/** - Type-3 pairing (BLS12-381) using py_ecc, hash-to-group, serialization
- **primitives/** - Signatures (Ed25519, pluggable), Shamir sharing, Lagrange utilities

### Layer 2: Protocols  
- **protocols/** - Core algorithms: Setup, ICA.Setup, KGC.Setup, ICA.Cert, ObtainKey/IssueKey, DKG interface

### Layer 3: Application & Orchestration
- **entities/** - Role wrappers: ICA, KGC, User (state management, protocol coordination)
- **scheme/** - Encrypt/Decrypt top-level assembly

### Layer 0: Common
- **config.py** - Global configuration, curve settings, domain separation
- **types.py** - Shared immutable data types (PublicParams, Certificate, PartialKey, etc.)

## Getting Started

### Installation

```bash
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
# or
python -m pip install -r requirements.txt
```

### Running Tests

```bash
# Test pairing backend and cryptographic primitives
.\.venv\Scripts\python.exe -m pytest tests/test_pairing.py -v

# Test protocol flow (Setup, Certificate, Key Issuance, Reconstruction)
.\.venv\Scripts\python.exe -m pytest tests/test_protocol.py -v

# Run all tests
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

## Usage Example

```python
from tbibe.entities.wrapper import ICA, KGC, User
from tbibe.protocols import setup
from tbibe.scheme.ibe import encrypt, decrypt

# 1. System setup
pp = setup.setup(security_parameter=128)

# 2. ICA initialization
ica = ICA()
ica.setup(128)

# 3. KGC setup (n=3 KGCs, threshold k=2)
kgc_result = setup.kgc_setup(pp, n=3, k=2)
kgcs = {i: KGC(i) for i in range(1, 4)}
for kgc in kgcs.values():
    kgc.setup_share(kgc_result)

# 4. User obtains certificate
identity = "alice@example.com"
user = User(identity)
user.obtain_certificate(ica, {1, 2, 3})  # Involve all KGCs

# 5. User requests partial keys from any k=2 KGCs
user.request_keys({1: kgcs[1], 2: kgcs[2]})

# 6. User reconstructs secret key
secret_key = user.reconstruct_secret_key(kgc_result)

# 7. Encrypt and decrypt
message = b"Hello, TB-IBE!"
ciphertext = encrypt(pp, identity, message, kgc_result.master_public_value)
plaintext = decrypt(secret_key, ciphertext)
assert plaintext == message
```

## Design Principles

1. **Interface Isolation**: Each layer exposes only stable interfaces; internal implementation details are hidden.
2. **Pluggability**: Signature scheme, DKG implementation, and other components can be swapped without API changes.
3. **Type Safety**: All cross-layer communication uses immutable dataclasses (tbibe.types) as contracts.
4. **Testability**: Each layer has independent tests; protocol tests compose layers without direct backend calls.

## DKG Strategy

- **First Cut (V0.1)**: Trusted-dealer adapter for rapid prototyping and testing.
- **Future (V0.2+)**: Real DKG implementations (Feldman VSS, Pedersen, GJKR) can be added via the DKGProvider interface without changing upper-layer APIs.

## Known Limitations

- GT element serialization (Ciphertext.c2) is a placeholder; production will require proper serialization.
- Session key derivation uses SHA-256 for simplicity; production should use HKDF.
- Encryption uses XOR masking; production should use authenticated encryption.
- Verification key indexing in key_issue.py requires protocol-level clarification from the paper.

## Testing Strategy

### Coverage
1. **Unit Tests** (test_pairing.py): Pairing properties, hash-to-group, codec round-trips.
2. **Protocol Tests** (test_protocol.py): Setup flows, certificate issuance, key distribution, reconstruction.
3. **Scheme Tests** (future): Encrypt/Decrypt correctness, ciphertext properties.
4. **Adversarial Tests** (future): Forged partial keys, certificate tampering, Theorem 4 validation.

### TODO
- [ ] Lagrange interpolation correctness tests
- [ ] Threshold boundary validation (|S| < k, |S| = k, |S| > k)
- [ ] Encryption/decryption round-trip tests
- [ ] Full end-to-end orchestration with multiple configurations
- [ ] Adversarial partial key injection (Theorem 4)
- [ ] Performance benchmarks for different (n, k) values

## Project Structure

```
tbibe/
├── __init__.py
├── config.py                  # Configuration and domain separation
├── types.py                   # Shared data types
├── pairing/                   # Pairing backend layer
│   ├── backend.py            # BLS12-381 operations
│   ├── hash_to_group.py       # Hash-to-curve
│   └── codec.py              # Serialization
├── primitives/               # Cryptographic primitives
│   ├── signatures.py         # Signature scheme abstraction
│   └── shamir.py            # Shamir sharing and Lagrange
├── protocols/                # Core protocols
│   ├── setup.py             # Setup, ICA.Setup, KGC.Setup
│   ├── dkg.py               # DKG interface and adapters
│   ├── certificate.py       # ICA.Cert
│   └── key_issue.py         # ObtainKey/IssueKey
├── entities/                 # Role wrappers
│   └── wrapper.py           # ICA, KGC, User
├── scheme/                   # Scheme layer
│   └── ibe.py               # Encrypt, Decrypt
└── serialization/            # Serialization helpers (if separated from codec)

tests/
├── test_pairing.py          # Pairing and crypto tests
├── test_protocol.py         # Protocol flow tests
├── test_encrypt_decrypt.py  # Scheme tests (planned)
└── test_consistency.py      # Adversarial tests (planned)
```

## References

- **Paper**: "Threshold Blind Identity-Based Encryption with Identity Authentication"
- **Curves**: BLS12-381 (Type-3 pairing) via py_ecc
- **Standards**: RFC 9380 (Hash-to-Curve), Ed25519 (signatures)

## License

To be determined by the project author.
