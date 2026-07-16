
# TB-IBE: Threshold Blind Identity-Based Encryption

Implementation of "Threshold Blind Identity-Based Encryption with Identity Authentication" based on the research paper, alongside implementations of alternative/comparative schemes (Emura et al. and Boneh-Boyen-Halevi).

## Supported Schemes

1. **TB-IBE (Primary)**: Threshold Blind Identity-Based Encryption with Identity Authentication. Supports blind signature-based certificate issuance by an ICA, threshold key issuance by $k$-out-of-$n$ KGCs, and secure decryption.
2. **Emura et al.**: Section 5.1 Pairing-based scheme from TCS 2022, adapted with Type-3 curve support (BLS12-381) and signature-based authentication.
3. **Boneh-Boyen-Halevi (BBH)**: A threshold variant of the Boneh-Boyen Identity-Based Encryption scheme with public share verifiability, adapted for Type-3 pairings.

## Architecture

The implementation follows a **three-layer architecture** with strict dependency isolation:

### Layer 1: Primitives & Cryptography
- **pairing/** - Type-3 pairing (BLS12-381) using `py_ecc`, hash-to-group, serialization
- **primitives/** - Signatures (Ed25519, pluggable), Shamir sharing, Lagrange utilities

### Layer 2: Protocols  
- **protocols/** - Core algorithms: Setup, ICA.Setup, KGC.Setup, ICA.Cert, ObtainKey/IssueKey, DKG interface

### Layer 3: Application & Orchestration
- **entities/** - Role wrappers: ICA, KGC, User (state management, protocol coordination)
- **scheme/** - Scheme implementations:
  - `ibe.py`: Top-level assembly for TB-IBE (Encrypt/Decrypt)
  - `bbh.py`: Boneh-Boyen-Halevi Threshold IBE implementation
  - `emura.py`: Emura et al. IBE implementation

### Layer 0: Common
- **config.py** - Global configuration, curve settings, domain separation
- **types.py** - Shared immutable data types (PublicParams, Certificate, PartialKey, etc.)

---

## Getting Started

### Installation

```bash
# Set up virtual environment
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install requirements and package in editable mode
python -m pip install -r requirements.txt
python -m pip install -e .
```

### Running Tests

Run all unit, integration, and adversarial tests via pytest:

```bash
# Run all tests
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

Specifically:
- **Pairing and Cryptographic Primitives**: `tests/test_pairing.py`
- **Lagrange & Shamir secret sharing**: `tests/test_lagrange.py`
- **TB-IBE Protocol flow**: `tests/test_protocol.py`
- **TB-IBE Encryption & Decryption**: `tests/test_encrypt_decrypt.py`
- **Adversarial & Consistency tests**: `tests/test_consistency.py`
- **Emura et al. scheme**: `tests/test_emura.py`
- **Boneh-Boyen-Halevi (BBH) scheme**: `tests/test_bbh.py`

### Running Benchmarks

Measure the performance of all three schemes across various $(n, k)$ threshold configurations:

```bash
# Run performance benchmarks
.\.venv\Scripts\python.exe tests/run_benchmark.py
```

The benchmarks output execution times for core primitive operations and end-to-end steps (Setup, Cert/Keygen, Encrypt, Decrypt) in a structured summary, and save results to [benchmark_results.json](file:///c:/Users/User/ESORICS%202019/benchmark_results.json).

---

## Usage Examples

### 1. TB-IBE Scheme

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

### 2. BBH Scheme

```python
from tbibe.scheme import bbh

# 1. Setup (n=5 KGCs, threshold k=3)
PK, VK, SK = bbh.setup(n=5, k=3)
identity = "alice@example.com"

# 2. Key Share Generation for each KGC
# temp depends only on (identity, PK), not on the server index — compute it once
# and reuse it across every share_key_gen/share_verify call for this identity.
temp = bbh.compute_temp(identity, PK)
shares = {}
for i in range(1, 6):
    shares[i] = bbh.share_key_gen(i, SK[i], identity, PK, VK[i], temp=temp)
    # Public verification of shares
    assert bbh.share_verify(identity, shares[i], i, VK, PK, temp=temp) is True

# 3. Combine k=3 shares to get decryption key
selected_shares = {i: shares[i] for i in [1, 3, 5]}
dID = bbh.combine(selected_shares, PK)

# 4. Encrypt and Decrypt
message = b"Secret message for Alice"
ct = bbh.encrypt(PK, identity, message)
assert bbh.validate_ct(identity, ct, PK) is True

# Already validated above, so skip decrypt()'s internal re-validation
plaintext = bbh.decrypt(identity, dID, ct, PK, skip_validation=True)
assert plaintext == message
```

### 3. Emura et al. Scheme

```python
from tbibe.scheme import emura

# 1. Initialize KGC and ICA keypairs
mpk, msk = emura.KGC_keygen()
vk, ik = emura.ICA_keygen()

# 2. ICA issues certificate and user-side trapdoor
identity = "alice@example.com"
cert, td = emura.ICA_cert(vk, ik, identity)

# 3. KGC issues partial key after verifying certificate
y2 = emura.issue_key(cert, mpk, msk, vk)

# 4. User obtains the final decryption key
sk_id = emura.obtain_key(y2, td, mpk)

# 5. Encrypt and Decrypt
message = b"Secret message for Alice"
ct = emura.encrypt(mpk, identity, message)
plaintext = emura.decrypt(sk_id, ct)
assert plaintext == message
```

---

## Design Principles

1. **Interface Isolation**: Each layer exposes only stable interfaces; internal implementation details are hidden.
2. **Pluggability**: Signature scheme, DKG implementation, and other components can be swapped without API changes.
3. **Type Safety**: All cross-layer communication uses immutable dataclasses (tbibe.types) as contracts.
4. **Testability**: Independent unit tests, boundary test cases, and adversarial validation are structured for each layer.

---

## Known Limitations

- GT element serialization (Ciphertext.c2) is a placeholder; production will require proper serialization.
- Session key derivation uses SHA-256 for simplicity; production should use HKDF.
- Encryption uses XOR masking; production should use authenticated encryption (AEAD).
- Verification key indexing in key_issue.py requires protocol-level clarification from the paper.

---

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
│   └── shamir.py            # Shamir sharing and Lagrange interpolation
├── protocols/                # Core protocols
│   ├── setup.py             # Setup, ICA.Setup, KGC.Setup
│   ├── dkg.py               # DKG interface and adapters
│   ├── certificate.py       # ICA.Cert
│   └── key_issue.py         # ObtainKey/IssueKey
├── entities/                 # Role wrappers
│   └── wrapper.py           # ICA, KGC, User
├── scheme/                   # Scheme layer
│   ├── ibe.py               # TB-IBE Encrypt/Decrypt
│   ├── bbh.py               # BBH Threshold IBE implementation
│   └── emura.py             # Emura et al. IBE implementation
└── serialization/            # Serialization helpers

tests/
├── test_pairing.py          # Pairing and codec unit tests
├── test_lagrange.py         # Shamir secret sharing and interpolation tests
├── test_protocol.py         # Core protocol flow and boundary tests
├── test_encrypt_decrypt.py  # TB-IBE encrypt/decrypt correctness
├── test_consistency.py      # Adversarial & invalid inputs validation
├── test_emura.py            # Emura scheme correctness
├── test_bbh.py              # BBH scheme correctness
└── run_benchmark.py         # Performance benchmark runner
```

## References

- **Paper**: "Threshold Blind Identity-Based Encryption with Identity Authentication"
- **Curves**: BLS12-381 (Type-3 pairing) via `py_ecc`
- **Standards**: RFC 9380 (Hash-to-Curve), Ed25519 (signatures)

## License

To be determined by the project author.
