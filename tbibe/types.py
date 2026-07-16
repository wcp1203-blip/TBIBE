"""
Core data types for TB-IBE.

All types are immutable carriers of data, with no cryptographic behavior.
They serve as contracts between layers to enforce clean dependency boundaries.
"""

from dataclasses import dataclass
from typing import Any, List, Dict, Optional, Tuple


@dataclass(frozen=True)
class PublicParams:
    """System public parameters (PP) from Setup.
    
    Attributes:
        curve_id: Identifier for the pairing curve (e.g., "bls12_381").
        hash_fn: Identifier for the hash-to-group function.
        security_parameter: Lambda, typically 128.
    """
    curve_id: str
    hash_fn: str
    security_parameter: int


@dataclass(frozen=True)
class ICAKeyPair:
    """ICA signing key pair from ICA.Setup.
    
    Attributes:
        public_key: ICA's verification key (opaque point/bytes).
        private_key: ICA's signing key (secret, must not be serialized).
        pp: Reference to PublicParams.
    """
    public_key: Any  # Will be pairing.backend.G2Point
    private_key: Any  # Backend-specific; kept as Any to hide pairing types
    pp: PublicParams


@dataclass(frozen=True)
class Share:
    """Shamir share of the master secret key (internal to KGC.Setup, not for export).
    
    Attributes:
        index: The x-coordinate (1-indexed KGC index).
        value: The y-coordinate (the share of f(index)).
    """
    index: int
    value: Any  # Scalar in the pairing field


@dataclass(frozen=True)
class KGCSetupResult:
    """Result of KGC.Setup(PP, n, k, dkg_provider).
    
    Attributes:
        pp: Reference to PublicParams.
        n: Total number of KGCs.
        k: Threshold.
        master_public_value: Y = g^MSK in G2.
        verification_keys: List of verification keys v_i for each KGC i (G2 points).
        shares: Dict mapping KGC index -> share (only for testing/dealer view;
                production KGCs only hold their own share).
        dkg_provider: The DKG provider used (for later DKG protocol invocation).
        verification_keys_by_index: Optional Dict[KGC index -> v_i (G2Point)], precomputed
                once by DKG providers that can derive per-party keys directly (e.g. a
                trusted dealer that knows the raw polynomial). When present, callers can
                look up v_i in O(1) instead of recomputing it from the public commitments
                via O(k) group operations on every key request. A DKG provider without
                this shortcut (e.g. a real Feldman VSS run) leaves this None, and callers
                fall back to the general commitment-based computation.
        verification_keys_g1_by_index: Same as above, but the G1-side w_i used for
                trapdoor removal during key reconstruction.
    """
    pp: PublicParams
    n: int
    k: int
    master_public_value: Any  # G2 point: g^MSK
    verification_keys: List[Any]  # List[G2Point]: v_0, v_1, ..., v_{k-1}
    verification_keys_g1: Optional[List[Any]] = None  # List[G1Point]: w_0, w_1, ..., w_{k-1}
    shares: Optional[Dict[int, Share]] = None  # For testing; not in production deploy
    dkg_provider: Optional[Any] = None  # Reference to DKGProvider instance
    verification_keys_by_index: Optional[Dict[int, Any]] = None  # Dict[index -> v_i (G2Point)]
    verification_keys_g1_by_index: Optional[Dict[int, Any]] = None  # Dict[index -> w_i (G1Point)]


@dataclass(frozen=True)
class Certificate:
    """Certificate from ICA.Cert(ID, I, ik_ICA).
    
    Bundles u_i, σ_i, and td_i per index to ensure they are never misused separately.
    
    Attributes:
        identity: The identity string (ID).
        index_set: Set of indices for which this cert was issued (the set I).
        entries: Dict[index -> (u_i, sigma_i, td_i)] where:
                  - u_i: H(ID) * g^{td_i} (G1 point)
                  - sigma_i: signature over (u_i, index)
                  - td_i: trapdoor (scalar)
        ica_public_key: ICA's verification key for later verification.
        pp: Reference to PublicParams.
    """
    identity: str
    index_set: Tuple[int, ...]  # Immutable; sorted list of indices
    entries: Dict[int, Tuple[Any, Any, Any]]  # Dict[index -> (u_i, sigma_i, td_i)]
    ica_public_key: Any  # ICA's public key (G2 point)
    pp: PublicParams


@dataclass(frozen=True)
class PartialKey:
    """Partial secret key μ_i = u_i^{SK_i} from ObtainKey/IssueKey.
    
    Attributes:
        identity: The identity string.
        kgc_index: Which KGC issued this partial key.
        value: μ_i (G1 point).
        cert: Reference to the certificate used to request this key.
    """
    identity: str
    kgc_index: int
    value: Any  # G1 point: u_i^{SK_i}
    cert: Certificate


@dataclass(frozen=True)
class SecretKey:
    """Reconstructed secret key sk_ID = H(ID)^{MSK} (user-side only).
    
    Attributes:
        identity: The identity string.
        value: sk_ID (G1 point).
        pp: Reference to PublicParams.
    """
    identity: str
    value: Any  # G1 point: H(ID)^{MSK}
    pp: PublicParams


@dataclass(frozen=True)
class Ciphertext:
    """Ciphertext from Encrypt(Y, ID, M).
    
    Attributes:
        identity: The target identity.
        c1: g^r (G2 point).
        c2: M * e(H(ID), Y)^r (GT element).
    """
    identity: str
    c1: Any  # G2 point: g^r
    c2: Any  # GT element: M * e(H(ID), Y)^r
    pp: PublicParams


@dataclass(frozen=True)
class ValidationResult:
    """Result of a validation operation (e.g., verify_partial_key).
    
    Attributes:
        is_valid: True if validation passed.
        reason: Human-readable reason if invalid; None if valid.
    """
    is_valid: bool
    reason: Optional[str] = None
