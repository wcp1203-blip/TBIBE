"""
Test suite for pairing backend and basic operations.

Validates:
- Pairing properties (bilinearity, non-degeneracy)
- Hash-to-group functions
- Codec encoding/decoding
"""

import pytest
from tbibe.pairing import backend, hash_to_group, codec


class TestPairingBackend:
    """Tests for pairing backend operations."""
    
    def test_generator_identities(self):
        """Verify that generators are valid."""
        g1 = backend.get_generator_g1()
        g2 = backend.get_generator_g2()
        
        assert g1 != backend.identity_g1()
        assert g2 != backend.identity_g2()
        assert backend.is_valid_g1_point(g1)
        assert backend.is_valid_g2_point(g2)
    
    def test_pairing_non_degeneracy(self):
        """Verify that e(g1, g2) ≠ 1."""
        g1 = backend.get_generator_g1()
        g2 = backend.get_generator_g2()
        
        result = backend.pairing_check(g1, g2)
        identity_gt = backend.identity_gt()
        
        assert result != identity_gt
    
    def test_scalar_multiplication(self):
        """Test scalar multiplication and addition."""
        g1 = backend.get_generator_g1()
        g2 = backend.get_generator_g2()
        
        a = 3
        b = 5
        
        # Test G1 multiplication
        p_3a = backend.mul_g1(g1, a)
        p_5a = backend.mul_g1(g1, b)
        p_8a = backend.mul_g1(g1, a + b)
        
        # (a+b)*G1 should equal a*G1 + b*G1
        p_sum = backend.add_g1(p_3a, p_5a)
        assert backend.normalize_g1(p_sum) == backend.normalize_g1(p_8a)
        
        # Similarly for G2
        q_3a = backend.mul_g2(g2, a)
        q_5a = backend.mul_g2(g2, b)
        q_8a = backend.mul_g2(g2, a + b)
        
        q_sum = backend.add_g2(q_3a, q_5a)
        assert backend.normalize_g2(q_sum) == backend.normalize_g2(q_8a)
    
    def test_pairing_bilinearity(self):
        """Test that e(a*G1, b*G2) = e(G1, G2)^(a*b)."""
        g1 = backend.get_generator_g1()
        g2 = backend.get_generator_g2()
        
        a = 7
        b = 11
        
        # Compute e(a*G1, b*G2)
        a_g1 = backend.mul_g1(g1, a)
        b_g2 = backend.mul_g2(g2, b)
        left = backend.pairing_check(a_g1, b_g2)
        
        # Compute e(G1, G2)^(a*b)
        base_pairing = backend.pairing_check(g1, g2)
        right = base_pairing ** (a * b)
        
        # They should be equal (or extremely close numerically)
        assert left == right or str(left) == str(right)


class TestHashToGroup:
    """Tests for hash-to-group functions."""
    
    def test_hash_identity_to_g1(self):
        """Test that different identities hash to different G1 points."""
        id1 = "alice@example.com"
        id2 = "bob@example.com"
        
        h1 = hash_to_group.hash_identity_to_g1(id1)
        h2 = hash_to_group.hash_identity_to_g1(id2)
        
        # Should be different
        assert backend.normalize_g1(h1) != backend.normalize_g1(h2)
        
        # Should be valid G1 points
        assert backend.is_valid_g1_point(h1)
        assert backend.is_valid_g1_point(h2)
    
    def test_hash_consistency(self):
        """Test that hashing the same identity twice produces the same result."""
        identity = "charlie@example.com"
        
        h1 = hash_to_group.hash_identity_to_g1(identity)
        h2 = hash_to_group.hash_identity_to_g1(identity)
        
        assert backend.normalize_g1(h1) == backend.normalize_g1(h2)
    
    def test_domain_separation(self):
        """Test that different domain separation tags produce different hashes."""
        identity = "dave@example.com"
        
        h1 = hash_to_group.hash_identity_to_g1(identity, b"TAG1")
        h2 = hash_to_group.hash_identity_to_g1(identity, b"TAG2")
        
        # Should be different
        assert backend.normalize_g1(h1) != backend.normalize_g1(h2)


class TestCodec:
    """Tests for encoding/decoding of group elements."""
    
    def test_encode_decode_g1(self):
        """Test G1 point encoding and decoding."""
        g1 = backend.get_generator_g1()
        
        # Multiply by a random scalar
        scalar = 123
        point = backend.mul_g1(g1, scalar)
        
        # Encode and decode
        encoded = codec.encode_g1_point(point)
        decoded = codec.decode_g1_point(encoded)
        
        # Should recover the same point
        assert backend.normalize_g1(point) == backend.normalize_g1(decoded)
    
    def test_encode_decode_g2(self):
        """Test G2 point encoding and decoding."""
        g2 = backend.get_generator_g2()
        
        # Multiply by a random scalar
        scalar = 456
        point = backend.mul_g2(g2, scalar)
        
        # Encode and decode
        encoded = codec.encode_g2_point(point)
        decoded = codec.decode_g2_point(encoded)
        
        # Should recover the same point
        assert backend.normalize_g2(point) == backend.normalize_g2(decoded)
    
    def test_identity_elements(self):
        """Test encoding/decoding of identity elements."""
        id_g1 = backend.identity_g1()
        id_g2 = backend.identity_g2()
        
        enc_g1 = codec.encode_g1_point(id_g1)
        enc_g2 = codec.encode_g2_point(id_g2)
        
        assert enc_g1["is_identity"]
        assert enc_g2["is_identity"]
        
        dec_g1 = codec.decode_g1_point(enc_g1)
        dec_g2 = codec.decode_g2_point(enc_g2)
        
        assert dec_g1 == id_g1
        assert dec_g2 == id_g2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
