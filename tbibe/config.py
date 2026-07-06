"""
Configuration and default parameters for TB-IBE implementation.

Centralizes curve selection, security parameters, thresholds, and domain separation.
No protocol logic should be hardcoded here; only defaults and configuration surfaces.
"""

from enum import Enum
from dataclasses import dataclass
from typing import Optional


class CurveType(Enum):
    """Supported pairing curves."""
    BLS12_381 = "bls12_381"  # Type-3 pairing, py_ecc native


@dataclass
class CurveConfig:
    """Configuration for a pairing curve."""
    curve_type: CurveType
    security_bits: int  # Target security level in bits
    
    
@dataclass
class ThresholdConfig:
    """Default threshold parameters."""
    n: int = 3  # Total number of KGCs
    k: int = 2  # Threshold for reconstruction


@dataclass
class DomainSeparationConfig:
    """Domain separation tags for hash-to-curve and domain-separated hashing."""
    hash_identity_to_g1: str = "TB-IBE-ID-to-G1"
    hash_message_to_g2: str = "TB-IBE-MSG-to-G2"
    certificate_label: str = "TB-IBE-CERT"
    signature_label: str = "TB-IBE-SIG"


@dataclass
class GlobalConfig:
    """Complete configuration snapshot."""
    curve: CurveConfig
    threshold: ThresholdConfig
    domain_separation: DomainSeparationConfig
    # Feature flags for future extensions
    enable_verbose_logging: bool = False


def load_default_config() -> GlobalConfig:
    """Load default configuration: BLS12-381, (n=3, k=2), standard domain separation."""
    return GlobalConfig(
        curve=CurveConfig(
            curve_type=CurveType.BLS12_381,
            security_bits=128,
        ),
        threshold=ThresholdConfig(n=3, k=2),
        domain_separation=DomainSeparationConfig(),
        enable_verbose_logging=False,
    )


def resolve_curve_config(curve_id: str) -> CurveConfig:
    """Resolve a curve configuration by identifier."""
    if curve_id == "bls12_381":
        return CurveConfig(
            curve_type=CurveType.BLS12_381,
            security_bits=128,
        )
    else:
        raise ValueError(f"Unknown curve: {curve_id}")


def resolve_threshold_defaults(n: Optional[int] = None, k: Optional[int] = None) -> ThresholdConfig:
    """Resolve threshold defaults, allowing partial overrides."""
    defaults = ThresholdConfig()
    if n is not None:
        defaults.n = n
    if k is not None:
        defaults.k = k
    if defaults.k > defaults.n:
        raise ValueError(f"Threshold k={defaults.k} cannot exceed total n={defaults.n}")
    return defaults
