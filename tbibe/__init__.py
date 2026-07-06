"""
TB-IBE: Threshold Blind Identity-Based Encryption with Identity Authentication.

Implements the TB-IBE scheme from the paper, with full threshold reconstruction support.
"""

__version__ = "0.1.0"

# Public API entry points
from tbibe.config import load_default_config, resolve_curve_config, resolve_threshold_defaults
from tbibe.types import (
    PublicParams,
    ICAKeyPair,
    Certificate,
    PartialKey,
    SecretKey,
    Ciphertext,
)

__all__ = [
    "load_default_config",
    "resolve_curve_config",
    "resolve_threshold_defaults",
    "PublicParams",
    "ICAKeyPair",
    "Certificate",
    "PartialKey",
    "SecretKey",
    "Ciphertext",
]
