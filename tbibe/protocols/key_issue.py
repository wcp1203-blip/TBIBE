"""
Key issuance and threshold reconstruction (ObtainKey/IssueKey protocol).

Implements the interactive protocol where users request partial keys from KGCs
and verify them before threshold reconstruction.
"""

from typing import Dict, Set, List, Any, Optional
from tbibe.types import PublicParams, Certificate, PartialKey, KGCSetupResult, ValidationResult
from tbibe.pairing import backend, hash_to_group
from tbibe.primitives import shamir


def compute_kgc_verification_key(
    verification_keys: List[backend.G2Point],
    kgc_index: int,
    field_order: int,
) -> backend.G2Point:
    """Compute the public verification key v_i = g^{f(i)} for KGC_i in G2.
    
    Given the commitments verification_keys = [g^{a_0}, g^{a_1}, ..., g^{a_{k-1}}],
    compute:
    v_i = ∏_{j=0}^{k-1} (g^{a_j})^{i^j}
    """
    result = backend.identity_g2()
    for j, commitment in enumerate(verification_keys):
        power = pow(kgc_index, j, field_order)
        term = backend.mul_g2(commitment, power)
        result = backend.add_g2(result, term)
    return result


def request_partial_key(
    certificate: Certificate,
    kgc_index: int,
    kgc_share: Any,  # The share SK_i from KGC
    kgc_public_key: backend.G2Point,  # v_i from KGC setup
) -> PartialKey:
    """Generate a partial key request and response (ObtainKey/IssueKey).
    
    The protocol flow:
    1. User sends (u_i, σ_i) from the certificate to KGC_i.
    2. KGC verifies the signature and certificate.
    3. KGC computes μ_i = u_i^{SK_i} and returns it.
    4. User verifies that e(μ_i, g) = e(u_i, v_i).
    
    This function simulates the response from the KGC.
    
    Args:
        certificate: User's Certificate.
        kgc_index: Index of the KGC.
        kgc_share: The secret share SK_i held by KGC_i.
        kgc_public_key: The public verification key v_i for KGC_i.
    
    Returns:
        A PartialKey object containing μ_i and metadata.
    
    Raises:
        ValueError: If the index is not in the certificate.
    """
    if kgc_index not in certificate.index_set:
        raise ValueError(f"KGC index {kgc_index} not in certificate index set {certificate.index_set}")
    
    if kgc_index not in certificate.entries:
        raise ValueError(f"Certificate entry for index {kgc_index} not found")
    
    u_i, _, _ = certificate.entries[kgc_index]
    
    # Compute μ_i = u_i^{SK_i}
    mu_i = backend.mul_g1(u_i, kgc_share)
    
    return PartialKey(
        identity=certificate.identity,
        kgc_index=kgc_index,
        value=mu_i,
        cert=certificate,
    )


def verify_partial_key(
    partial_key: PartialKey,
    kgc_public_key: backend.G2Point,  # v_i for KGC_i
    master_public_value: backend.G2Point,  # Y = g^{MSK}
) -> ValidationResult:
    """Verify a partial key using the pairing check e(μ_i, g) = e(u_i, v_i).
    
    According to the TB-IBE paper (Lemma 1), this check ensures:
    - μ_i is a valid partial key for the identity in the certificate.
    - It was correctly formed using the KGC's secret share.
    - Any tampering with μ_i will cause this check to fail.
    
    Args:
        partial_key: The PartialKey to verify.
        kgc_public_key: v_i (G2 point) for KGC_i.
        master_public_value: Y = g^{MSK} (for logging/future use).
    
    Returns:
        ValidationResult with is_valid and optional reason.
    """
    cert = partial_key.cert
    kgc_idx = partial_key.kgc_index
    
    if kgc_idx not in cert.entries:
        return ValidationResult(is_valid=False, reason=f"Certificate entry for index {kgc_idx} not found")
    
    u_i, _, _ = cert.entries[kgc_idx]
    mu_i = partial_key.value
    
    # Check e(μ_i, g) = e(u_i, v_i) with a single shared final exponentiation
    # instead of two independent pairing calls (final exponentiation dominates
    # py_ecc's pairing cost).
    g2 = backend.get_generator_g2()
    is_valid = backend.pairing_equality_check([(mu_i, g2)], [(u_i, kgc_public_key)])

    if is_valid:
        return ValidationResult(is_valid=True)
    else:
        return ValidationResult(is_valid=False, reason="Pairing check failed: e(μ_i, g) ≠ e(u_i, v_i)")


def collect_and_validate_partial_keys(
    partial_keys: Dict[int, PartialKey],
    kgc_setup_result: KGCSetupResult,
) -> Dict[int, PartialKey]:
    """Collect and validate a set of partial keys.
    
    Verifies that:
    1. Each partial key passes the pairing check.
    2. The set has at least k partial keys. 
    3. All partial keys are for the same identity.
    
    Args:
        partial_keys: Dict mapping KGC index -> PartialKey.
        kgc_setup_result: The KGCSetupResult containing verification keys and threshold.
    
    Returns:
        Dict of validated partial keys (same as input if all valid).
    
    Raises:
        ValueError: If validation fails.
    """
    if len(partial_keys) < kgc_setup_result.k:
        raise ValueError(
            f"Need at least k={kgc_setup_result.k} partial keys, "
            f"got {len(partial_keys)}"
        )
    
    # Check all are for the same identity
    identities = set(pk.identity for pk in partial_keys.values())
    if len(identities) > 1:
        raise ValueError(f"Partial keys are for different identities: {identities}")
    
    # Verify each partial key
    verified_keys = {}
    for kgc_idx, partial_key in partial_keys.items():
        if kgc_idx < 1 or kgc_idx > kgc_setup_result.n:
            raise ValueError(f"KGC index {kgc_idx} out of range [1, {kgc_setup_result.n}]")
        
        # v_i is specific to KGC i. If the DKG provider precomputed per-index keys
        # (e.g. a trusted dealer, which knows every party's raw share), reuse that
        # O(1) lookup; every user's key request would otherwise redo the O(k) group
        # operations in compute_kgc_verification_key for the same, unchanging v_i.
        if kgc_setup_result.verification_keys_by_index is not None:
            kgc_vkey = kgc_setup_result.verification_keys_by_index[kgc_idx]
        else:
            field_order = backend.get_field_order()
            kgc_vkey = compute_kgc_verification_key(
                kgc_setup_result.verification_keys,
                kgc_idx,
                field_order,
            )

        result = verify_partial_key(partial_key, kgc_vkey, kgc_setup_result.master_public_value)
        
        if not result.is_valid:
            raise ValueError(f"Partial key from KGC {kgc_idx} failed verification: {result.reason}")
        
        verified_keys[kgc_idx] = partial_key
    
    return verified_keys


def reconstruct_secret_key_in_exponent(
    partial_keys: Dict[int, PartialKey],
    identity: str,
    pp: PublicParams,
    verification_keys_g1: Optional[List[backend.G1Point]] = None,
    verification_keys_g1_by_index: Optional[Dict[int, backend.G1Point]] = None,
) -> Any:
    """Reconstruct the secret key sk_ID = H(ID)^{MSK} from partial keys.

    Uses Lagrange interpolation in the exponent:
    sk_ID = ∏_i (μ_i)^{λ_i}

    where λ_i are Lagrange coefficients for the set of partial key indices.

    Args:
        partial_keys: Dict mapping KGC index -> PartialKey.
        identity: The identity (for verification and caching).
        pp: PublicParams.
        verification_keys_g1: ICA's verification commitments in G1 for polynomial evaluation.
        verification_keys_g1_by_index: Optional precomputed Dict[index -> w_i], e.g. from a
            trusted-dealer DKG provider. When present, w_i is looked up directly (O(1))
            instead of being recomputed from verification_keys_g1 (O(k) per index) — the
            same w_i would otherwise be re-derived from scratch for every user's key
            reconstruction even though it never changes after setup.

    Returns:
        The reconstructed secret key (G1 point): H(ID)^{MSK}.
    
    Raises:
        ValueError: If reconstruction fails.
    """
    if not partial_keys:
        raise ValueError("Cannot reconstruct with empty partial key set")
    
    # Verify all are for the same identity
    identities = set(pk.identity for pk in partial_keys.values())
    if len(identities) != 1:
        raise ValueError(f"Partial keys are for different identities: {identities}")
    
    if identity not in identities:
        raise ValueError(f"Partial keys are not for the requested identity {identity}")
    
    # Extract indices and values
    indices = sorted(partial_keys.keys())
    field_order = backend.get_field_order()
    
    # If G1 verification keys are provided, we evaluate them at each index i to compute
    # w_i = g1^{SK_i} and remove the trapdoor: μ'_i = μ_i · (w_i^{td_i})^{-1} = H(ID)^{SK_i}
    values_dict = {}
    for idx in indices:
        mu_i = partial_keys[idx].value
        if verification_keys_g1_by_index is not None:
            w_idx = verification_keys_g1_by_index[idx]
            # Extract trapdoor td_i
            cert = partial_keys[idx].cert
            _, _, td_i = cert.entries[idx]

            minus_td_i = (field_order - td_i) % field_order
            w_inv_td = backend.mul_g1(w_idx, minus_td_i)
            mu_prime_i = backend.add_g1(mu_i, w_inv_td)
            values_dict[idx] = mu_prime_i
        elif verification_keys_g1 is not None:
            w_idx = backend.identity_g1()
            for j, commitment in enumerate(verification_keys_g1):
                power = pow(idx, j, field_order)
                term = backend.mul_g1(commitment, power)
                w_idx = backend.add_g1(w_idx, term)

            # Extract trapdoor td_i
            cert = partial_keys[idx].cert
            _, _, td_i = cert.entries[idx]
            
            # Compute w_idx^{-td_i} = w_idx^{field_order - td_i}
            minus_td_i = (field_order - td_i) % field_order
            w_inv_td = backend.mul_g1(w_idx, minus_td_i)
            
            # Remove trapdoor: mu'_i = mu_i * w_idx^{-td_i}
            mu_prime_i = backend.add_g1(mu_i, w_inv_td)
            values_dict[idx] = mu_prime_i
        else:
            values_dict[idx] = mu_i
    
    # Reconstruct using Lagrange in exponent
    sk_id = shamir.reconstruct_in_exponent(values_dict, indices, field_order)
    
    return sk_id
