"""
DKG (Distributed Key Generation) interface and implementations.

Defines the DKGProvider abstract interface and provides a trusted-dealer adapter
for the first runnable version. Real DKG implementations (Feldman VSS, Pedersen, etc.)
can be added later without changing the protocol API.
"""

from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional
from tbibe.types import PublicParams, Share
from tbibe.pairing import backend, hash_to_group
from tbibe.primitives import shamir


class DKGProvider(ABC):
    """Abstract interface for distributed key generation.
    
    Implementations must provide a way to generate a shared master secret key
    distributed among n parties with threshold k.
    """
    
    @abstractmethod
    def generate_setup(self, pp: PublicParams, n: int, k: int) -> Dict[str, Any]:
        """Generate a DKG setup.
        
        Args:
            pp: PublicParams.
            n: Total number of parties.
            k: Threshold.
        
        Returns:
            Dict with keys:
                - "master_public_value": Y = g^{MSK} (G2 point)
                - "verification_keys": List of v_0, v_1, ..., v_{k-1} (G2 points)
                - "shares": Dict[index -> Share] (may be None in production DKG)
        """
        pass
    
    @abstractmethod
    def get_share_for(self, index: int) -> Share:
        """Get the secret share for a specific party index.
        
        Args:
            index: Party index (1-indexed).
        
        Returns:
            The Share for this party.
        """
        pass
    
    @abstractmethod
    def get_verification_key(self, index: int) -> backend.G2Point:
        """Get the verification key for a specific party index.
        
        Args:
            index: Party index (0-indexed for v_i, typically 0 <= i < k).
        
        Returns:
            The verification key (G2 point).
        """
        pass
    
    @abstractmethod
    def get_master_public_value(self) -> backend.G2Point:
        """Get the master public value Y = g^{MSK}.
        
        Returns:
            Y (G2 point).
        """
        pass


class TrustedDealerDKGProvider(DKGProvider):
    """Trusted-dealer implementation of DKG for testing and first-version deployment.
    
    A single trusted dealer generates the polynomial and distributes shares.
    This is NOT suitable for production where no dealer can be trusted;
    use a real DKG (Feldman, Pedersen, GJKR) for that.
    """
    
    def __init__(self, pp: PublicParams, n: int, k: int):
        """Initialize the trusted-dealer DKG.
        
        Args:
            pp: PublicParams.
            n: Total number of parties.
            k: Threshold.
        """
        self.pp = pp
        self.n = n
        self.k = k
        self._setup_result: Optional[Dict[str, Any]] = None
    
    def generate_setup(self, pp: PublicParams, n: int, k: int) -> Dict[str, Any]:
        """Generate setup by sampling a random polynomial and distributing shares.
        
        The dealer:
        1. Samples a random secret (the MSK).
        2. Samples a polynomial f(x) of degree k-1 with f(0) = MSK.
        3. Evaluates f at points 1, 2, ..., n to get shares.
        4. Computes public commitments g^{a_i} for each coefficient.
        
        Args:
            pp: PublicParams.
            n: Total number of parties.
            k: Threshold.
        
        Returns:
            Dict with "master_public_value", "verification_keys", and "shares".
        """
        if k > n or k < 1:
            raise ValueError(f"Invalid threshold: k={k}, n={n}")
        
        # Sample random MSK
        field_order = backend.get_field_order()
        msk = backend.random_scalar()
        
        # Sample polynomial f(x) = msk + a_1*x + ... + a_{k-1}*x^{k-1}
        coefficients = shamir.sample_polynomial(msk, k - 1, field_order)
        
        # Compute public commitments: v_i = g^{a_i}
        g2 = backend.get_generator_g2()
        verification_keys = [backend.mul_g2(g2, coeff) for coeff in coefficients]
        
        # Y = g^{MSK} = v_0 = g^{a_0}
        master_public_value = verification_keys[0]
        
        # Compute public commitments in G1 (needed for trapdoor removal in G1)
        g1 = backend.get_generator_g1()
        verification_keys_g1 = [backend.mul_g1(g1, coeff) for coeff in coefficients]
        
        # Distribute shares to parties 1, 2, ..., n using the SAME coefficients.
        # The trusted dealer knows each party's raw share f(i), so it can also derive
        # that party's public verification keys v_i = g2^{f(i)} and w_i = g1^{f(i)}
        # directly (1 scalar mult each) instead of leaving every future caller to
        # recompute them from the public commitments via O(k) group operations. A real
        # (non-trusted-dealer) DKG cannot take this shortcut, since no single party
        # knows another party's raw share; it would leave these two dicts as None.
        shares_dict = {}
        verification_keys_by_index = {}
        verification_keys_g1_by_index = {}
        for i in range(1, n + 1):
            f_i = shamir.evaluate_polynomial(coefficients, i, field_order)
            shares_dict[i] = f_i
            verification_keys_by_index[i] = backend.mul_g2(g2, f_i)
            verification_keys_g1_by_index[i] = backend.mul_g1(g1, f_i)

        # Convert to Share objects
        shares_objects = {}
        for index, value in shares_dict.items():
            shares_objects[index] = Share(index=index, value=value)

        # Cache the setup result
        self._setup_result = {
            "master_public_value": master_public_value,
            "verification_keys": verification_keys,
            "verification_keys_g1": verification_keys_g1,
            "shares": shares_objects,
            "verification_keys_by_index": verification_keys_by_index,
            "verification_keys_g1_by_index": verification_keys_g1_by_index,
            "msk": msk,  # Only for dealer; not in production
            "coefficients": coefficients,  # Only for dealer; not in production
        }

        return {
            "master_public_value": master_public_value,
            "verification_keys": verification_keys,
            "verification_keys_g1": verification_keys_g1,
            "shares": shares_objects,
            "verification_keys_by_index": verification_keys_by_index,
            "verification_keys_g1_by_index": verification_keys_g1_by_index,
        }
    
    def get_share_for(self, index: int) -> Share:
        """Get the share for a specific party.
        
        Args:
            index: Party index (1-indexed).
        
        Returns:
            The Share object.
        
        Raises:
            RuntimeError: If setup has not been called.
            ValueError: If index is out of range.
        """
        if self._setup_result is None:
            raise RuntimeError("generate_setup() must be called first")
        
        if index < 1 or index > self.n:
            raise ValueError(f"Index {index} out of range [1, {self.n}]")
        
        return self._setup_result["shares"][index]
    
    def get_verification_key(self, index: int) -> backend.G2Point:
        """Get the verification key for a coefficient.
        
        Args:
            index: Coefficient index (0-indexed, 0 <= index < k).
        
        Returns:
            The G2 point v_index = g^{a_index}.
        
        Raises:
            RuntimeError: If setup has not been called.
            ValueError: If index is out of range.
        """
        if self._setup_result is None:
            raise RuntimeError("generate_setup() must be called first")
        
        if index < 0 or index >= self.k:
            raise ValueError(f"Verification key index {index} out of range [0, {self.k})")
        
        return self._setup_result["verification_keys"][index]
    
    def get_master_public_value(self) -> backend.G2Point:
        """Get Y = g^{MSK}.
        
        Returns:
            The G2 point Y.
        
        Raises:
            RuntimeError: If setup has not been called.
        """
        if self._setup_result is None:
            raise RuntimeError("generate_setup() must be called first")
        
        return self._setup_result["master_public_value"]
