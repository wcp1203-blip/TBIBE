"""
Boneh-Boyen-Halevi (BBH) Threshold Identity-Based Encryption scheme.
Type-3 Curve adaptation with Public Share Verifiability.
"""

from typing import Tuple, Dict, List, Any, Optional
from tbibe.pairing import backend
from tbibe.primitives import shamir

def hash_identity_to_scalar(identity: str) -> int:
    """Hash identity to a scalar in Z_p."""
    import hashlib
    digest = hashlib.sha256(identity.encode('utf-8')).digest()
    val = int.from_bytes(digest, 'big')
    return val % backend.get_field_order()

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

def setup(n: int, k: int) -> Tuple[Dict[str, Any], Dict[int, Any], Dict[int, Any]]:
    """Setup(n, k) -> (PK, VK, SK)
    
    Generates public parameters PK, verification keys VK, and secret key shares SK.
    """
    g1 = backend.get_generator_g1()
    g2_base = backend.get_generator_g2()
    
    # h1 is a random G1 point: g1^beta
    beta = backend.random_scalar()
    h1 = backend.mul_g1(g1, beta)
    
    order = backend.get_field_order()
    alpha = backend.random_scalar()
    g1_alpha = backend.mul_g1(g1, alpha)
    
    # Generate polynomial of degree k-1 with f(0) = alpha
    poly = shamir.sample_polynomial(alpha, k - 1, order)
    
    SK = {}
    VK = {}
    for i in range(1, n + 1):
        f_i = shamir.evaluate_polynomial(poly, i, order)
        # SK_i = g2_base^f(i) in G2
        SK[i] = backend.mul_g2(g2_base, f_i)
        # v_i = g1^f(i) in G1
        VK[i] = backend.mul_g1(g1, f_i)
        
    PK = {
        "g1": g1,
        "g1_alpha": g1_alpha,
        "g2_base": g2_base,
        "h1": h1,
        "pairing_const": backend.pairing_check(g1_alpha, g2_base)
    }
    
    return PK, VK, SK

def share_key_gen(i: int, SK_i: Any, ID: str, PK: Dict[str, Any], v_i: Any) -> Tuple[Any, Any]:
    """ShareKeyGen(i, SK_i, ID, PK, v_i) -> (w_i0, w_i1)
    
    w_i0 = v_i * temp^r in G1
    w_i1 = g2_base^r in G2
    """
    r = backend.random_scalar()
    
    id_val = hash_identity_to_scalar(ID)
    # temp = g1_alpha^ID * h1
    g1_alpha = PK["g1_alpha"]
    h1 = PK["h1"]
    temp = backend.add_g1(backend.mul_g1(g1_alpha, id_val), h1)
    
    # w_i0 = v_i * temp^r (v_i serves as SK_i')
    temp_r = backend.mul_g1(temp, r)
    w_i0 = backend.add_g1(v_i, temp_r)
    
    # w_i1 = g2_base^r
    g2_base = PK["g2_base"]
    w_i1 = backend.mul_g2(g2_base, r)
    
    return w_i0, w_i1

def share_verify(ID: str, share: Tuple[Any, Any], i: int, VK: Dict[int, Any], PK: Dict[str, Any]) -> bool:
    """ShareVerify(ID, share, i, VK, PK) -> bool
    
    e(v_i, g2_base) * e(temp, w_i1) == e(w_i0, g2_base)
    """
    w_i0, w_i1 = share
    v_i = VK[i]
    g2_base = PK["g2_base"]
    
    id_val = hash_identity_to_scalar(ID)
    g1_alpha = PK["g1_alpha"]
    h1 = PK["h1"]
    temp = backend.add_g1(backend.mul_g1(g1_alpha, id_val), h1)
    
    lhs1 = backend.pairing_check(v_i, g2_base)
    lhs2 = backend.pairing_check(temp, w_i1)
    lhs = lhs1 * lhs2
    
    rhs = backend.pairing_check(w_i0, g2_base)
    
    return lhs == rhs or str(lhs) == str(rhs)

def combine(shares: Dict[int, Tuple[Any, Any]], PK: Dict[str, Any]) -> Tuple[Any, Any]:
    """Combine({theta_1, ..., theta_k}) -> (w0, w1)"""
    indices = sorted(shares.keys())
    order = backend.get_field_order()
    coeffs = shamir.lagrange_coefficients(indices, order)
    
    # w0 = product(w_i0 ^ lambda_i) in G1
    w0 = backend.identity_g1()
    for i in indices:
        lambda_i = coeffs[i]
        w_i0 = shares[i][0]
        term = backend.mul_g1(w_i0, lambda_i)
        w0 = backend.add_g1(w0, term)
        
    # w1 = product(w_i1 ^ lambda_i) in G2
    w1 = backend.identity_g2()
    for i in indices:
        lambda_i = coeffs[i]
        w_i1 = shares[i][1]
        term = backend.mul_g2(w_i1, lambda_i)
        w1 = backend.add_g2(w1, term)
        
    return w0, w1

def encrypt(PK: Dict[str, Any], ID: str, M: bytes) -> Dict[str, Any]:
    """Encrypt(PK, ID, M) -> ct
    
    pairing_const = e(g1_alpha, g2_base) (precomputed)
    A = M ^ KDF(pairing_const^s)
    B = g2_base^s
    C1 = temp^s
    """
    s = backend.random_scalar()
    
    pairing_const = PK["pairing_const"]
    session_key_element = pairing_const ** s
    session_key_bytes = _derive_session_key(session_key_element, ID.encode('utf-8'))
    A = _xor_bytes(M, session_key_bytes[:len(M)])
    
    g2_base = PK["g2_base"]
    B = backend.mul_g2(g2_base, s)
    
    id_val = hash_identity_to_scalar(ID)
    g1_alpha = PK["g1_alpha"]
    h1 = PK["h1"]
    temp = backend.add_g1(backend.mul_g1(g1_alpha, id_val), h1)
    C1 = backend.mul_g1(temp, s)
    
    return {
        "A": A,
        "B": B,
        "C1": C1,
        "ID": ID
    }

def validate_ct(ID: str, ct: Dict[str, Any], PK: Dict[str, Any]) -> bool:
    """ValidateCT(ID, ct, PK) -> bool
    
    e(C1, g2_base) == e(temp, B)
    """
    C1 = ct["C1"]
    B = ct["B"]
    g2_base = PK["g2_base"]
    
    id_val = hash_identity_to_scalar(ID)
    g1_alpha = PK["g1_alpha"]
    h1 = PK["h1"]
    temp = backend.add_g1(backend.mul_g1(g1_alpha, id_val), h1)
    
    lhs = backend.pairing_check(C1, g2_base)
    rhs = backend.pairing_check(temp, B)
    
    return lhs == rhs or str(lhs) == str(rhs)

def decrypt(ID: str, dID: Tuple[Any, Any], ct: Dict[str, Any], PK: Dict[str, Any]) -> Optional[bytes]:
    """Decrypt(ID, dID, ct, PK) -> M"""
    if not validate_ct(ID, ct, PK):
        return None
        
    w0, w1 = dID
    A = ct["A"]
    B = ct["B"]
    C1 = ct["C1"]
    g2_base = PK["g2_base"]
    
    # Consistency check: pairing_const * e(temp, w1) == e(w0, g2_base)
    id_val = hash_identity_to_scalar(ID)
    g1_alpha = PK["g1_alpha"]
    h1 = PK["h1"]
    temp = backend.add_g1(backend.mul_g1(g1_alpha, id_val), h1)
    
    pairing_const = PK["pairing_const"]
    lhs = pairing_const * backend.pairing_check(temp, w1)
    rhs = backend.pairing_check(w0, g2_base)
    
    if not (lhs == rhs or str(lhs) == str(rhs)):
        return None
        
    # M = A ^ KDF(e(w0, B) / e(C1, w1))
    num = backend.pairing_check(w0, B)
    den = backend.pairing_check(C1, w1)
    
    # Division in target group: num * den^-1
    session_key_element = num / den
    session_key_bytes = _derive_session_key(session_key_element, ID.encode('utf-8'))
    M = _xor_bytes(A, session_key_bytes[:len(A)])
    return M
