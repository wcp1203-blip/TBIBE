"""
Signature scheme: pluggable abstraction and default implementation (Ed25519).

This layer defines a SignatureScheme interface that higher layers use,
without tying them to any specific algorithm.
"""

from abc import ABC, abstractmethod
from typing import Any, Tuple
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.backends import default_backend


class SignatureScheme(ABC):
    """Abstract interface for a signature scheme."""
    
    @abstractmethod
    def keygen(self) -> Tuple[Any, Any]:
        """Generate a new signing key pair.
        
        Returns:
            (private_key, public_key) tuple.
        """
        pass
    
    @abstractmethod
    def sign(self, private_key: Any, message: bytes) -> bytes:
        """Sign a message.
        
        Args:
            private_key: Private key from keygen.
            message: Message bytes to sign.
        
        Returns:
            Signature bytes.
        """
        pass
    
    @abstractmethod
    def verify(self, public_key: Any, message: bytes, signature: bytes) -> bool:
        """Verify a signature.
        
        Args:
            public_key: Public key from keygen.
            message: Message bytes that were signed.
            signature: Signature to verify.
        
        Returns:
            True if signature is valid, False otherwise.
        """
        pass
    
    @abstractmethod
    def public_key_bytes(self, public_key: Any) -> bytes:
        """Serialize a public key to bytes.
        
        Args:
            public_key: Public key object.
        
        Returns:
            Serialized public key bytes.
        """
        pass
    
    @abstractmethod
    def private_key_bytes(self, private_key: Any) -> bytes:
        """Serialize a private key to bytes.
        
        Args:
            private_key: Private key object.
        
        Returns:
            Serialized private key bytes.
        """
        pass
    
    @abstractmethod
    def public_key_from_bytes(self, data: bytes) -> Any:
        """Deserialize a public key from bytes.
        
        Args:
            data: Serialized public key bytes.
        
        Returns:
            Public key object.
        """
        pass
    
    @abstractmethod
    def private_key_from_bytes(self, data: bytes) -> Any:
        """Deserialize a private key from bytes.
        
        Args:
            data: Serialized private key bytes.
        
        Returns:
            Private key object.
        """
        pass


class Ed25519Scheme(SignatureScheme):
    """Ed25519 signature scheme implementation."""
    
    def keygen(self) -> Tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
        """Generate a new Ed25519 key pair."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        return private_key, public_key
    
    def sign(self, private_key: ed25519.Ed25519PrivateKey, message: bytes) -> bytes:
        """Sign a message with Ed25519."""
        return private_key.sign(message)
    
    def verify(self, public_key: ed25519.Ed25519PublicKey, message: bytes, signature: bytes) -> bool:
        """Verify an Ed25519 signature."""
        try:
            public_key.verify(signature, message)
            return True
        except Exception:
            return False
    
    def public_key_bytes(self, public_key: ed25519.Ed25519PublicKey) -> bytes:
        """Serialize public key in raw format (32 bytes)."""
        return public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    
    def private_key_bytes(self, private_key: ed25519.Ed25519PrivateKey) -> bytes:
        """Serialize private key in raw format (32 bytes)."""
        return private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    
    def public_key_from_bytes(self, data: bytes) -> ed25519.Ed25519PublicKey:
        """Deserialize a public key from raw bytes (32 bytes)."""
        if len(data) != 32:
            raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(data)}")
        return ed25519.Ed25519PublicKey.from_public_bytes(data)
    
    def private_key_from_bytes(self, data: bytes) -> ed25519.Ed25519PrivateKey:
        """Deserialize a private key from raw bytes (32 bytes)."""
        if len(data) != 32:
            raise ValueError(f"Ed25519 private key must be 32 bytes, got {len(data)}")
        return ed25519.Ed25519PrivateKey.from_private_bytes(data)


# Default global instance
_default_scheme = None


def get_default_scheme() -> SignatureScheme:
    """Get the default signature scheme (Ed25519)."""
    global _default_scheme
    if _default_scheme is None:
        _default_scheme = Ed25519Scheme()
    return _default_scheme


def set_default_scheme(scheme: SignatureScheme):
    """Set a custom default signature scheme."""
    global _default_scheme
    _default_scheme = scheme
