"""
Scheme layer: Encrypt and Decrypt implementation.

Top-level assembly of the TB-IBE encryption scheme.
This is the only place where Encrypt and Decrypt should be called.
"""

import os
from typing import Union, Any
from tbibe.types import PublicParams, SecretKey, Ciphertext
from tbibe.pairing import backend, hash_to_group


def encrypt(pp: PublicParams, identity: str, message: bytes, master_public_value: backend.G2Point) -> Ciphertext:
    """Encrypt(Y, ID, M) → C: Encrypt a message for an identity.
    
    The encryption is:
    - r ← random scalar
    - C1 = g^r
    - C2 = M ⊕ e(H(ID), Y)^r
    
    Here we use XOR for simplicity, but in practice, would use authenticated encryption
    or encapsulation with a KDF.
    
    Args:
        pp: PublicParams from setup().
        identity: The target identity string.
        message: The plaintext message bytes.
        master_public_value: Y = g^{MSK} from KGC setup.
    
    Returns:
        A Ciphertext object.
    """
    # Sample random r
    r = backend.random_scalar()
    
    # Compute C1 = g^r
    g2 = backend.get_generator_g2()
    c1 = backend.mul_g2(g2, r)
    
    # Hash identity to G1
    h_id = hash_to_group.hash_identity_to_g1(identity)
    
    # Compute session key: e(H(ID), Y)^r
    pairing_result = backend.pairing_check(h_id, master_public_value)
    
    # Exponentiate the pairing result by r
    # Note: GT exponentiation is not directly supported in py_ecc for all implementations
    # This is a placeholder; actual implementation might need special GT arithmetic
    session_key_element = pairing_result ** r  # Simplified; GT operations vary by library
    
    # For now, use a simple hash-based derivation of the session key
    # In production, use proper key derivation (HKDF, etc.)
    session_key_bytes = _derive_session_key(session_key_element, identity.encode('utf-8'))
    
    # Encrypt message: C2 = M ⊕ session_key
    c2 = _xor_bytes(message, session_key_bytes[:len(message)])
    
    # Return ciphertext as a placeholder structure
    # In the paper, C2 is M · e(H(ID), Y)^r, so we store the encrypted message
    return Ciphertext(
        identity=identity,
        c1=c1,
        c2=c2,  # Placeholder: encrypted message (not a GT element yet)
        pp=pp,
    )


def decrypt(secret_key: SecretKey, ciphertext: Ciphertext) -> bytes:
    """Decrypt(sk_ID, C) → M: Decrypt a ciphertext using a secret key.
    
    The decryption is:
    - M = C2 / e(sk_ID, C1)
    
    Equivalently, if C = (g^r, M · e(H(ID), Y)^r), then:
    - e(sk_ID, C1) = e(H(ID)^{MSK}, g^r) = e(H(ID), g)^{MSK·r} = e(H(ID), Y)^r
    - M = C2 / e(sk_ID, C1)
    
    Args:
        secret_key: The reconstructed secret key sk_ID.
        ciphertext: The ciphertext to decrypt.
    
    Returns:
        The decrypted plaintext bytes.
    
    Raises:
        ValueError: If identity or keys don't match, or decryption fails.
    """
    # Verify identity match
    if secret_key.identity != ciphertext.identity:
        raise ValueError(f"Identity mismatch: secret key for '{secret_key.identity}', ciphertext for '{ciphertext.identity}'")
    
    # Verify public parameters match
    if secret_key.pp.curve_id != ciphertext.pp.curve_id:
        raise ValueError("Curve mismatch between secret key and ciphertext")
    
    # Extract components
    sk_id = secret_key.value  # H(ID)^{MSK}
    c1 = ciphertext.c1  # g^r
    c2 = ciphertext.c2  # Encrypted message (in placeholder form)
    
    # Compute session key: e(sk_ID, C1) = e(H(ID)^{MSK}, g^r) = e(H(ID), Y)^r
    session_key_element = backend.pairing_check(sk_id, c1)
    
    # Derive session key (same as encryption)
    session_key_bytes = _derive_session_key(session_key_element, ciphertext.identity.encode('utf-8'))
    
    # Decrypt: M = C2 ⊕ session_key
    message = _xor_bytes(c2, session_key_bytes[:len(c2)])
    
    return message


def _derive_session_key(pairing_element: Any, identity: bytes, key_length: int = 32) -> bytes:
    """Derive a symmetric key from a pairing element and identity.
    
    This is a simple key derivation using SHA-256.
    In production, use HKDF or similar.
    
    Args:
        pairing_element: The pairing result.
        identity: The identity bytes.
        key_length: Desired key length in bytes.
    
    Returns:
        Derived key bytes.
    """
    import hashlib
    
    # Convert pairing element to bytes (simplified)
    element_bytes = str(pairing_element).encode('utf-8')
    
    # Hash: SHA-256(element || identity)
    h = hashlib.sha256()
    h.update(element_bytes)
    h.update(identity)
    digest = h.digest()
    
    # If more bytes needed, use multiple rounds
    key = digest
    while len(key) < key_length:
        h = hashlib.sha256()
        h.update(digest)
        h.update(key)
        digest = h.digest()
        key += digest
    
    return key[:key_length]


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with key (pad key if necessary).
    
    Args:
        data: The data to XOR.
        key: The key to XOR with.
    
    Returns:
        XOR result.
    """
    if len(key) < len(data):
        raise ValueError("Key is too short for data")
    
    return bytes(a ^ b for a, b in zip(data, key[:len(data)]))
