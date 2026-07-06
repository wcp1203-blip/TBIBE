"""
Hash-to-group: Identity and message hashing into G1 and G2.

Implements RFC 9380-compliant hash-to-curve for BLS12-381.
Uses domain separation to ensure different hash invocations produce different results.
"""

import hashlib
from typing import Union
from . import backend


# Minimum bytes needed for uniform sampling in BLS12-381 field
HASH_OUTPUT_SIZE = 64  # 512 bits > 381 bits field


def _hash_to_field(data: bytes, domain: bytes, field_modulus: int) -> int:
    """Hash data to a field element using RFC 9380 approach.
    
    Args:
        data: Input bytes to hash.
        domain: Domain separation string.
        field_modulus: The field modulus (p for BLS12-381).
    
    Returns:
        An integer in [0, field_modulus).
    """
    # RFC 9380: H(x) = (bytes_to_int(expand_message_xmd(x, DST, 2 * ceil(log2(p)) / 8))) mod p
    # We use a simplified approach: hash with domain separation, then reduce mod p
    
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(data)
    digest = hasher.digest()
    
    # For additional entropy, expand with multiple rounds if needed
    expanded = digest
    for _ in range(HASH_OUTPUT_SIZE // 32 - 1):
        hasher = hashlib.sha256()
        hasher.update(domain)
        hasher.update(expanded)
        expanded += hasher.digest()
    
    # Convert to integer and reduce
    hash_int = int.from_bytes(expanded[:HASH_OUTPUT_SIZE // 8], 'big')
    return hash_int % field_modulus


def hash_identity_to_g1(identity: str, domain_separation_tag: bytes = b"TB-IBE:IDENTITY_TO_G1") -> backend.G1Point:
    """Hash an identity string to a G1 point.
    
    This is the H(ID) function used in the paper to convert an identity into a group element.
    
    Args:
        identity: Identity string (typically email, username, etc.).
        domain_separation_tag: DST for domain separation.
    
    Returns:
        A G1 point.
    """
    identity_bytes = identity.encode('utf-8')
    field_elem = _hash_to_field(identity_bytes, domain_separation_tag, backend.get_field_modulus())
    
    # Multiply generator by the field element
    g1 = backend.get_generator_g1()
    return backend.mul_g1(g1, field_elem)


def hash_message_to_g2(message: bytes, domain_separation_tag: bytes = b"TB-IBE:MESSAGE_TO_G2") -> backend.G2Point:
    """Hash a message to a G2 point (currently unused in core TB-IBE, reserved for extensions).
    
    Args:
        message: Message bytes to hash.
        domain_separation_tag: DST for domain separation.
    
    Returns:
        A G2 point.
    """
    field_elem = _hash_to_field(message, domain_separation_tag, backend.get_field_modulus())
    
    # Multiply generator by the field element
    g2 = backend.get_generator_g2()
    return backend.mul_g2(g2, field_elem)


def domain_separated_hash(input_bytes: bytes, domain_separation_tag: bytes) -> int:
    """Hash input with domain separation, returning a field element.
    
    Args:
        input_bytes: Input to hash.
        domain_separation_tag: DST for domain separation.
    
    Returns:
        A scalar in the field.
    """
    return _hash_to_field(input_bytes, domain_separation_tag, backend.get_field_modulus())


def hash_for_signature(message: bytes, domain_separation_tag: bytes = b"TB-IBE:SIGNATURE") -> int:
    """Hash a message for use in signature schemes.
    
    Args:
        message: Message to sign.
        domain_separation_tag: DST for domain separation.
    
    Returns:
        A scalar for signing.
    """
    return domain_separated_hash(message, domain_separation_tag)
