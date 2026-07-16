"""
Protocols: Setup, ICA.Setup, KGC.Setup orchestration.

These are the initialization protocols from the paper.
They coordinate with the pairing backend and DKG provider without directly calling backend functions.
"""

from typing import Optional, Any
from tbibe.types import PublicParams, ICAKeyPair, KGCSetupResult, Share
from tbibe.config import load_default_config
from tbibe.pairing import backend, hash_to_group
from tbibe.primitives import signatures, shamir


def setup(security_parameter: int = 128) -> PublicParams:
    """Setup(λ) → PP: Generate system public parameters.
    
    Args:
        security_parameter: Lambda (security bits), typically 128.
    
    Returns:
        PublicParams containing curve and hash function identifiers.
    """
    config = load_default_config()
    
    return PublicParams(
        curve_id=config.curve.curve_type.value,
        hash_fn="sha256_rfc9380",  # RFC 9380-compliant hash-to-curve
        security_parameter=security_parameter,
    )


def ica_setup(pp: PublicParams) -> ICAKeyPair:
    """ICA.Setup(PP) → (ik_ICA, vk_ICA): Generate ICA signing key pair.
    
    Args:
        pp: PublicParams from setup().
    
    Returns:
        ICAKeyPair with public and private keys.
    """
    sig_scheme = signatures.get_default_scheme()
    private_key, public_key = sig_scheme.keygen()
    
    return ICAKeyPair(
        public_key=public_key,
        private_key=private_key,
        pp=pp,
    )


def kgc_setup(
    pp: PublicParams,
    n: int,
    k: int,
    dkg_provider: Optional[Any] = None,
) -> KGCSetupResult:
    """KGC.Setup(PP, n, k, dkg_provider) → (Y, VK_KGC, {SK_i}).
    
    Orchestrates the KGC setup using a DKG provider interface.
    
    Args:
        pp: PublicParams from setup().
        n: Total number of KGCs.
        k: Threshold (minimum for reconstruction).
        dkg_provider: A DKGProvider instance that implements key generation and verification.
                     If None, will use trusted-dealer adapter by default.
    
    Returns:
        KGCSetupResult containing Y, verification keys, and shares.
    
    Raises:
        ValueError: If k > n or k < 1.
    """
    if k > n or k < 1:
        raise ValueError(f"Invalid threshold: k={k}, n={n}")
    
    # If no DKG provider is supplied, use the default (trusted-dealer adapter)
    if dkg_provider is None:
        from tbibe.protocols.dkg import TrustedDealerDKGProvider
        dkg_provider = TrustedDealerDKGProvider(pp=pp, n=n, k=k)
    
    # Invoke DKG to generate setup
    dkg_result = dkg_provider.generate_setup(pp, n, k)
    
    # Extract the results
    master_public_value = dkg_result["master_public_value"]
    verification_keys = dkg_result["verification_keys"]
    verification_keys_g1 = dkg_result.get("verification_keys_g1")
    shares = dkg_result.get("shares")  # May be None in production DKG
    # Precomputed per-index v_i/w_i (only available from DKG providers that can derive
    # them directly, e.g. a trusted dealer); None for providers without this shortcut.
    verification_keys_by_index = dkg_result.get("verification_keys_by_index")
    verification_keys_g1_by_index = dkg_result.get("verification_keys_g1_by_index")

    return KGCSetupResult(
        pp=pp,
        n=n,
        k=k,
        master_public_value=master_public_value,
        verification_keys=verification_keys,
        verification_keys_g1=verification_keys_g1,
        shares=shares,
        dkg_provider=dkg_provider,
        verification_keys_by_index=verification_keys_by_index,
        verification_keys_g1_by_index=verification_keys_g1_by_index,
    )
