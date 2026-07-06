"""
Tests for Shamir secret sharing and Lagrange reconstruction.
"""

import pytest
from tbibe.primitives import shamir
from tbibe.pairing import backend


def test_shamir_split_and_reconstruct_exact_threshold():
    modulus = backend.get_field_order()
    secret = backend.random_scalar()

    n = 5
    k = 3
    shares = shamir.split_secret(secret, n, k, modulus)

    # Pick any k shares
    selected = {i: shares[i] for i in list(shares.keys())[:k]}

    recovered = shamir.reconstruct_at_zero(selected, modulus)
    assert recovered == secret


def test_shamir_reconstruct_above_threshold():
    modulus = backend.get_field_order()
    secret = backend.random_scalar()

    n = 6
    k = 4
    shares = shamir.split_secret(secret, n, k, modulus)

    # Use k+1 shares
    selected_indices = list(shares.keys())[: k + 1]
    selected = {i: shares[i] for i in selected_indices}
    recovered = shamir.reconstruct_at_zero(selected, modulus)
    assert recovered == secret


def test_shamir_insufficient_shares_raises_or_wrong():
    modulus = backend.get_field_order()
    secret = backend.random_scalar()

    n = 4
    k = 3
    shares = shamir.split_secret(secret, n, k, modulus)

    # Use only k-1 shares
    selected = {i: shares[i] for i in list(shares.keys())[: k - 1]}

    # Reconstruction with insufficient shares should not equal secret
    recovered = shamir.reconstruct_at_zero(selected, modulus)
    assert recovered != secret


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
