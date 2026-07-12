"""
Emura et al. (TCS 2022, Section 5.1 Pairing-based scheme) with Type-3 Curve support.
"""

import json
from typing import Tuple, Dict, Any, Optional
from tbibe.pairing import backend, hash_to_group
from tbibe.primitives import signatures

def serialize_g1_point(point: backend.G1Point) -> bytes:
    """Serialize a G1 point deterministically to bytes for signing."""
    if point == backend.identity_g1():
        return b"identity_g1"
    normalized = backend.normalize_g1(point)
    return f"{hex(normalized[0])}:{hex(normalized[1])}".encode('utf-8')

def _derive_session_key(pairing_element: Any, identity: bytes, key_length: int = 32) -> bytes:
    """Derive a symmetric key from a pairing element and identity."""
    import hashlib
    element_bytes = str(pairing_element).encode('utf-8')
    h = hashlib.sha256()
    h.update(element_bytes)
    h.update(identity)
    digest = h.digest()
    key = digest
    while len(key) < key_length:
        h = hashlib.sha256()
        h.update(digest)
        h.update(key)
        digest = h.digest()
        key += digest
    return key[:key_length]

def _xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with key."""
    if len(key) < len(data):
        raise ValueError("Key is too short for data")
    return bytes(a ^ b for a, b in zip(data, key[:len(data)]))

def KGC_keygen() -> Tuple[Dict[str, Any], backend.Scalar]:
    """KGC.KeyGen() -> (mpk, msk)
    
    Y = g2^x
    Y' = g1^x
    mpk = (Y, Y'), msk = x
    """
    x = backend.random_scalar()
    g2 = backend.get_generator_g2()
    g1 = backend.get_generator_g1()
    Y = backend.mul_g2(g2, x)
    Y_prime = backend.mul_g1(g1, x)
    mpk = {
        "Y": Y,
        "Y_prime": Y_prime
    }
    return mpk, x

def ICA_keygen() -> Tuple[Any, Any]:
    """ICA.KeyGen() -> (vk, ik)
    
    vk is verification key (public), ik is issue key (private)
    """
    sig_scheme = signatures.get_default_scheme()
    priv_key, pub_key = sig_scheme.keygen()
    return pub_key, priv_key

def ICA_cert(vk: Any, ik: Any, ID: str) -> Tuple[Dict[str, Any], backend.Scalar]:
    """ICA.Cert(vk, ik, ID) -> (cert, td)
    
    u_ID = H(ID)
    y1 <- Z_p
    u1 = g1^y1
    u2 = u_ID * u1
    sigma = Sig.Sign(ik, u2)
    cert = (u2, sigma), td = y1
    """
    u_id = hash_to_group.hash_identity_to_g1(ID)
    y1 = backend.random_scalar()
    g1 = backend.get_generator_g1()
    u1 = backend.mul_g1(g1, y1)
    u2 = backend.add_g1(u_id, u1)
    
    # Sign the G1 point u2
    serialized_u2 = serialize_g1_point(u2)
    sig_scheme = signatures.get_default_scheme()
    sigma = sig_scheme.sign(ik, serialized_u2)
    
    cert = {
        "u2": u2,
        "sigma": sigma
    }
    return cert, y1

def issue_key(cert: Dict[str, Any], mpk: Dict[str, Any], msk: backend.Scalar, vk: Any) -> Optional[backend.G1Point]:
    """IssueKey(cert, mpk, msk) -> y2
    
    Verify Sig.Verify(vk, u2, sigma)
    y2 = u2^x
    """
    u2 = cert["u2"]
    sigma = cert["sigma"]
    
    # Verify the signature
    serialized_u2 = serialize_g1_point(u2)
    sig_scheme = signatures.get_default_scheme()
    if not sig_scheme.verify(vk, serialized_u2, sigma):
        return None
        
    y2 = backend.mul_g1(u2, msk)
    return y2

def obtain_key(y2: backend.G1Point, td: backend.Scalar, mpk: Dict[str, Any]) -> backend.G1Point:
    """ObtainKey(y2, td, mpk) -> skID
    
    Y'_inv_y1 = (Y')^(-td)
    skID = y2 * Y'_inv_y1
    """
    Y_prime = mpk["Y_prime"]
    # (Y')^(-y1)
    order = backend.get_field_order()
    neg_td = (-td) % order
    Y_prime_inv_y1 = backend.mul_g1(Y_prime, neg_td)
    
    # skID = y2 * Y'_prime_inv_y1 (elliptic curve addition)
    sk_id = backend.add_g1(y2, Y_prime_inv_y1)
    return sk_id

def encrypt(mpk: Dict[str, Any], ID: str, M: bytes) -> Dict[str, Any]:
    """Encrypt(mpk, ID, M) -> ct
    
    u_ID = H(ID)
    s <- Z_p
    c0 = g2^s
    pairing_val = e(u_ID, Y)
    session_key_element = pairing_val^s
    c1 = M ^ KDF(session_key_element)
    """
    u_id = hash_to_group.hash_identity_to_g1(ID)
    s = backend.random_scalar()
    g2 = backend.get_generator_g2()
    c0 = backend.mul_g2(g2, s)
    
    Y = mpk["Y"]
    pairing_val = backend.pairing_check(u_id, Y)
    session_key_element = pairing_val ** s
    
    session_key_bytes = _derive_session_key(session_key_element, ID.encode('utf-8'))
    c1 = _xor_bytes(M, session_key_bytes[:len(M)])
    
    return {
        "c0": c0,
        "c1": c1,
        "ID": ID
    }

def decrypt(sk_ID: backend.G1Point, ct: Dict[str, Any]) -> bytes:
    """Decrypt(skID, ct) -> M
    
    session_key_element = e(skID, c0)
    M = c1 ^ KDF(session_key_element)
    """
    c0 = ct["c0"]
    c1 = ct["c1"]
    ID = ct["ID"]
    
    session_key_element = backend.pairing_check(sk_ID, c0)
    session_key_bytes = _derive_session_key(session_key_element, ID.encode('utf-8'))
    M = _xor_bytes(c1, session_key_bytes[:len(c1)])
    return M
