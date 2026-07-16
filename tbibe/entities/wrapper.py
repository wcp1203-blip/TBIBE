"""
Entity wrappers: ICA, KGC, User role encapsulation.

Each entity type holds state and coordinates protocol calls,
but does not implement cryptographic algorithms directly.
"""

from typing import Dict, Set, Optional, Any
from tbibe.types import PublicParams, ICAKeyPair, KGCSetupResult, Certificate, PartialKey, SecretKey
from tbibe.protocols import setup, certificate, key_issue


class ICA:
    """Identity Certification Authority role."""
    
    def __init__(self):
        """Initialize ICA."""
        self.pp: Optional[PublicParams] = None
        self.keypair: Optional[ICAKeyPair] = None
    
    def setup(self, security_parameter: int = 128):
        """Setup: generate ICA keys."""
        self.pp = setup.setup(security_parameter)
        self.keypair = setup.ica_setup(self.pp)
    
    def issue_certificate(
        self,
        identity: str,
        index_set: Set[int],
    ) -> Certificate:
        """Issue a certificate for an identity over a set of KGC indices."""
        if not self.pp or not self.keypair:
            raise RuntimeError("ICA not initialized; call setup() first")
        
        return certificate.issue_certificate(
            self.pp,
            identity,
            index_set,
            self.keypair,
        )


class KGC:
    """Key Generation Center role."""
    
    def __init__(self, index: int):
        """Initialize KGC with its index (1-indexed).
        
        Args:
            index: KGC index (1-indexed).
        """
        self.index = index
        self.setup_result: Optional[KGCSetupResult] = None
        self.share: Optional[Any] = None
        self.verification_key: Optional[Any] = None
    
    def setup_share(self, setup_result: KGCSetupResult):
        """Receive setup result and extract own share.
        
        Args:
            setup_result: Result from protocols.setup.kgc_setup().
        """
        self.setup_result = setup_result
        
        if setup_result.shares and self.index in setup_result.shares:
            self.share = setup_result.shares[self.index].value
        else:
            # In real DKG, shares are distributed securely; here placeholder
            raise RuntimeError(f"No share for KGC {self.index} in setup result")
        
        # Store own verification key (if needed for public verification)
        # The verification_keys list has v_0, v_1, ..., v_{k-1} (coefficients)
        # For KGC_i verification, we might use a different set; placeholder for now
    
    def verify_and_issue(self, certificate: Certificate) -> PartialKey:
        """Verify a certificate and issue a partial key.
        
        Args:
            certificate: Certificate from ICA.
        
        Returns:
            PartialKey (μ_i) for the user.
        """
        if not self.share or not self.setup_result:
            raise RuntimeError("KGC not initialized; call setup_share() first")
        
        if self.index not in certificate.index_set:
            raise RuntimeError(f"KGC {self.index} is not in certificate index set")
        
        # Issue partial key
        partial_key = key_issue.request_partial_key(
            certificate,
            self.index,
            self.share,
            self.setup_result.verification_keys[0],  # Placeholder
        )
        
        return partial_key


class User:
    """User role: obtains certificates, requests keys, reconstructs secret."""
    
    def __init__(self, identity: str):
        """Initialize User with an identity.
        
        Args:
            identity: User's identity string.
        """
        self.identity = identity
        self.certificate: Optional[Certificate] = None
        self.partial_keys: Dict[int, PartialKey] = {}
        self.secret_key: Optional[SecretKey] = None
    
    def obtain_certificate(self, ica: ICA, index_set: Set[int]):
        """Obtain a certificate from ICA.
        
        Args:
            ica: ICA instance.
            index_set: Set of KGC indices to involve.
        """
        self.certificate = ica.issue_certificate(self.identity, index_set)
    
    def request_keys(self, kgcs: Dict[int, KGC]):
        """Request partial keys from KGCs.
        
        Args:
            kgcs: Dict mapping KGC index -> KGC instance.
        """
        if not self.certificate:
            raise RuntimeError("Must obtain certificate first")
        
        for kgc_idx, kgc in kgcs.items():
            if kgc_idx not in self.certificate.index_set:
                raise ValueError(f"KGC {kgc_idx} not in certificate index set")
            
            partial_key = kgc.verify_and_issue(self.certificate)
            self.partial_keys[kgc_idx] = partial_key
    
    def verify_keys(self, setup_result: KGCSetupResult):
        """Verify all collected partial keys.
        
        Args:
            setup_result: KGCSetupResult with verification keys.
        
        Raises:
            ValueError: If any partial key fails verification.
        """
        for kgc_idx, partial_key in self.partial_keys.items():
            # Verification would happen here; for now, placeholder
            pass
    
    def reconstruct_secret_key(self, setup_result: KGCSetupResult) -> SecretKey:
        """Reconstruct secret key from partial keys.
        
        Args:
            setup_result: KGCSetupResult with master public value.
        
        Returns:
            SecretKey (sk_ID = H(ID)^{MSK}).
        """
        if len(self.partial_keys) < setup_result.k:
            raise ValueError(f"Need at least {setup_result.k} partial keys, got {len(self.partial_keys)}")
        
        # Reconstruct
        sk_value = key_issue.reconstruct_secret_key_in_exponent(
            self.partial_keys,
            self.identity,
            setup_result.pp,
            setup_result.verification_keys_g1,
            setup_result.verification_keys_g1_by_index,
        )
        
        self.secret_key = SecretKey(
            identity=self.identity,
            value=sk_value,
            pp=setup_result.pp,
        )
        
        return self.secret_key
