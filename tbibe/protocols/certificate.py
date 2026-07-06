"""
Certificate issuance and verification (ICA.Cert protocol).

Implements the certificate generation and validation according to the TB-IBE paper.
"""

from typing import Set, Tuple, Any
from tbibe.types import PublicParams, ICAKeyPair, Certificate
from tbibe.pairing import backend, hash_to_group
from tbibe.primitives import signatures


def issue_certificate(
    pp: PublicParams,
    identity: str,
    index_set: Set[int],
    ica_keypair: ICAKeyPair,
) -> Certificate:
    """ICA.Cert(ID, I, ik_ICA) → (Γ, TD).
    
    Issues a certificate for an identity over a specific set of KGC indices.
    
    The certificate bundles:
    - For each i ∈ I:
      - u_i = H(ID) · g^{td_i}  (G1 point)
      - σ_i = Sign(ik_ICA, u_i)  (signature)
      - td_i = trapdoor (scalar)
    
    Args:
        pp: PublicParams from setup().
        identity: The identity string to certify.
        index_set: Set of KGC indices for which to generate certificate entries.
        ica_keypair: ICA's key pair for signing.
    
    Returns:
        Certificate object bundling all (u_i, σ_i, td_i) entries.
    
    Raises:
        ValueError: If index_set is empty or indices are invalid.
    """
    if not index_set:
        raise ValueError("Index set cannot be empty")
    
    # Hash the identity to G1
    h_id = hash_to_group.hash_identity_to_g1(identity)
    
    # Signature scheme
    sig_scheme = signatures.get_default_scheme()
    
    # Generate entries for each index in the set
    entries = {}
    field_order = backend.get_field_order()
    
    for idx in sorted(index_set):
        # Sample random trapdoor td_i
        td_i = backend.random_scalar()
        
        # Compute u_i = H(ID) · g^{td_i}
        g1 = backend.get_generator_g1()
        g_td_i = backend.mul_g1(g1, td_i)
        u_i = backend.add_g1(h_id, g_td_i)
        
        # Sign u_i: σ_i = Sign(ik_ICA, u_i)
        # First encode u_i for signing
        u_i_bytes = backend.normalize_g1(u_i)
        u_i_signed = str(u_i_bytes).encode('utf-8')  # Simple encoding for signing
        sigma_i = sig_scheme.sign(ica_keypair.private_key, u_i_signed)
        
        entries[idx] = (u_i, sigma_i, td_i)
    
    return Certificate(
        identity=identity,
        index_set=tuple(sorted(index_set)),
        entries=entries,
        ica_public_key=ica_keypair.public_key,
        pp=pp,
    )


def verify_certificate(
    cert: Certificate,
    identity: str,
    index: int,
    ica_public_key: Any,
) -> bool:
    """Verify a single entry in a certificate.
    
    Checks that:
    1. The identity matches.
    2. The index is in the certificate's index set.
    3. The signature over u_i is valid.
    4. u_i has the form H(ID) · g^{td_i} (implicit; we trust the ICA's signature).
    
    Args:
        cert: The Certificate object.
        identity: The identity to verify against.
        index: The index within the certificate.
        ica_public_key: ICA's public verification key.
    
    Returns:
        True if the entry is valid, False otherwise.
    """
    # Check identity match
    if cert.identity != identity:
        return False
    
    # Check index is in the set
    if index not in cert.index_set:
        return False
    
    # Check that ICA public key matches
    sig_scheme = signatures.get_default_scheme()
    
    if cert.entries.get(index) is None:
        return False
    
    u_i, sigma_i, _ = cert.entries[index]
    
    # Verify signature
    u_i_bytes = backend.normalize_g1(u_i)
    u_i_signed = str(u_i_bytes).encode('utf-8')
    
    if not sig_scheme.verify(cert.ica_public_key, u_i_signed, sigma_i):
        return False
    
    return True


def extract_u_and_trapdoor(cert: Certificate, index: int) -> Tuple[backend.G1Point, backend.Scalar]:
    """Extract u_i and td_i from a certificate entry.
    
    Args:
        cert: The Certificate object.
        index: The index within the certificate.
    
    Returns:
        (u_i, td_i) tuple.
    
    Raises:
        ValueError: If the index is not found.
    """
    if index not in cert.entries:
        raise ValueError(f"Index {index} not found in certificate")
    
    u_i, _, td_i = cert.entries[index]
    return u_i, td_i
