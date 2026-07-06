"""
Shamir secret sharing and Lagrange interpolation for threshold cryptography.

Provides tools for splitting a secret into shares and reconstructing at zero exponent.
"""

import random
from typing import List, Dict, Tuple, Any
from tbibe.pairing import backend


def sample_polynomial(secret: backend.Scalar, degree: int, field_modulus: int) -> List[backend.Scalar]:
    """Generate a random polynomial with given secret as constant term.
    
    f(x) = secret + a_1 * x + a_2 * x^2 + ... + a_degree * x^degree
    
    Args:
        secret: The secret value (constant term a_0).
        degree: Degree of polynomial (k-1 for k-out-of-n).
        field_modulus: The field modulus (curve order for scalars).
    
    Returns:
        List of coefficients [a_0, a_1, ..., a_degree].
    """
    coefficients = [secret]
    for _ in range(degree):
        random_coeff = random.randint(1, field_modulus - 1)
        coefficients.append(random_coeff)
    return coefficients


def evaluate_polynomial(coefficients: List[backend.Scalar], x: backend.Scalar, field_modulus: int) -> backend.Scalar:
    """Evaluate polynomial at point x using Horner's method.
    
    f(x) = coefficients[0] + coefficients[1]*x + ... + coefficients[d]*x^d
    
    Args:
        coefficients: List of polynomial coefficients.
        x: The evaluation point.
        field_modulus: The field modulus for reduction.
    
    Returns:
        f(x) mod field_modulus.
    """
    result = 0
    for coeff in reversed(coefficients):
        result = (result * x + coeff) % field_modulus
    return result


def split_secret(secret: backend.Scalar, n: int, k: int, field_modulus: int) -> Dict[int, backend.Scalar]:
    """Split a secret into n shares with threshold k (Shamir sharing).
    
    Args:
        secret: The secret to split.
        n: Total number of shares.
        k: Threshold (minimum shares to reconstruct).
        field_modulus: The field modulus.
    
    Returns:
        Dict mapping share_index -> share_value.
        Indices are 1-indexed (1, 2, ..., n).
    
    Raises:
        ValueError: If k > n or k < 1.
    """
    if k > n or k < 1:
        raise ValueError(f"Invalid threshold: k={k}, n={n}")
    
    # Generate polynomial of degree k-1 with secret as constant term
    poly = sample_polynomial(secret, k - 1, field_modulus)
    
    # Evaluate at points 1, 2, ..., n
    shares = {}
    for i in range(1, n + 1):
        shares[i] = evaluate_polynomial(poly, i, field_modulus)
    
    return shares


def lagrange_coefficients(indices: List[int], field_modulus: int) -> Dict[int, backend.Scalar]:
    """Compute Lagrange interpolation coefficients for reconstruction at x=0.
    
    Given a set of indices {i_0, i_1, ..., i_{k-1}}, compute:
    λ_i = ∏_{j≠i} (-x_j) / (x_i - x_j)
    
    where x_i are the indices.
    
    Args:
        indices: List of share indices (e.g., [1, 3, 5]).
        field_modulus: The field modulus.
    
    Returns:
        Dict mapping index -> λ_i coefficient.
    """
    indices = sorted(indices)
    coeffs = {}
    
    for i in indices:
        numerator = 1
        denominator = 1
        
        for j in indices:
            if i != j:
                numerator = (numerator * (-j)) % field_modulus
                denominator = (denominator * (i - j)) % field_modulus
        
        # Compute modular inverse of denominator
        inv_denom = pow(denominator, field_modulus - 2, field_modulus)  # Fermat's little theorem
        coeffs[i] = (numerator * inv_denom) % field_modulus
    
    return coeffs


def reconstruct_at_zero(shares: Dict[int, backend.Scalar], field_modulus: int) -> backend.Scalar:
    """Reconstruct secret f(0) from shares using Lagrange interpolation.
    
    Args:
        shares: Dict mapping share_index -> share_value.
        field_modulus: The field modulus.
    
    Returns:
        The reconstructed secret f(0).
    
    Raises:
        ValueError: If not enough shares are provided.
    """
    indices = list(shares.keys())
    lagrange_coeffs = lagrange_coefficients(indices, field_modulus)
    
    secret = 0
    for i in indices:
        secret = (secret + lagrange_coeffs[i] * shares[i]) % field_modulus
    
    return secret


def reconstruct_in_exponent(partial_values: Dict[int, Any], indices: List[int], field_modulus: int) -> Any:
    """Reconstruct a secret from partial exponentiations using Lagrange in the exponent.
    
    Given μ_i = g^{f(i)} for indices in the set, compute g^{f(0)} by:
    g^{f(0)} = ∏_i (μ_i)^{λ_i} where λ_i are Lagrange coefficients.
    
    This is the main operation used in TB-IBE key reconstruction.
    
    Args:
        partial_values: Dict mapping index -> partial value (e.g., μ_i).
        indices: List of indices to use for reconstruction.
        field_modulus: The field modulus.
    
    Returns:
        The reconstructed value (e.g., sk_ID = H(ID)^{MSK}).
    
    Raises:
        ValueError: If indices don't match keys in partial_values.
    """
    indices = sorted(indices)
    
    # Verify all indices are present
    if set(indices) != set(partial_values.keys()):
        raise ValueError("Mismatch between indices and partial_values keys")
    
    # Compute Lagrange coefficients
    lagrange_coeffs = lagrange_coefficients(indices, field_modulus)
    
    # Reconstruct in exponent
    # Start with identity, then multiply by (μ_i)^{λ_i}
    result = backend.identity_g1()  # Assume partial values are G1 points
    
    for i in indices:
        lambda_i = lagrange_coeffs[i]
        mu_i = partial_values[i]
        
        # Exponentiate: mu_i^{lambda_i}
        term = backend.mul_g1(mu_i, lambda_i)
        
        # Multiply into result
        result = backend.add_g1(result, term)
    
    return result
