"""
Pairing backend using py_ecc BLS12-381 (Type-3 pairing).

Encapsulates all py_ecc dependencies so higher layers never import py_ecc directly.
Exposes a stable interface: G1Point, G2Point, GTElement, and basic operations.
"""

from typing import NewType, Tuple, Any, Optional
from py_ecc.bls import G2ProofOfPossession as bls
from py_ecc.bls.ciphersuites import G2ProofOfPossession
from py_ecc.optimized_bls12_381 import (
    G1, G2, field_modulus, curve_order,
    normalize, multiply, add, neg, 
    pairing, is_on_curve,
    b as b_g1, b2 as b_g2,
    FQ, FQ2, FQ12, Z1, Z2, is_inf,
)

# Type aliases: Hide py_ecc types behind our own names
G1Point = Any  # py_ecc G1 point; pair (x, y) on G1
G2Point = Any  # py_ecc G2 point
GTElement = Any  # py_ecc GT element (pairing result)
Scalar = Any  # Field element (scalar)


# Canonical generators for BLS12-381
def get_generator_g1() -> G1Point:
    """Returns the standard generator for G1."""
    return G1


def get_generator_g2() -> G2Point:
    """Returns the standard generator for G2."""
    return G2


def identity_g1() -> G1Point:
    """Returns the identity element of G1."""
    return Z1


def identity_g2() -> G2Point:
    """Returns the identity element of G2."""
    return Z2


def construct_g1_point(x: int, y: int) -> G1Point:
    """Constructs a G1 point from affine coordinates."""
    return (FQ(x), FQ(y), FQ.one())


def construct_g2_point(x: Tuple[int, int], y: Tuple[int, int]) -> G2Point:
    """Constructs a G2 point from affine coordinates."""
    return (FQ2(list(x)), FQ2(list(y)), FQ2.one())


def identity_gt() -> GTElement:
    """Returns the identity element of GT (the multiplicative group)."""
    return FQ12.one()


def random_scalar() -> Scalar:
    """Generates a random scalar in the field."""
    import random
    return random.randint(1, curve_order - 1)


def add_g1(p1: G1Point, p2: G1Point) -> G1Point:
    """Adds two G1 points."""
    return add(p1, p2)


def mul_g1(point: G1Point, scalar: Scalar) -> G1Point:
    """Multiplies a G1 point by a scalar."""
    return multiply(point, scalar)


def add_g2(p1: G2Point, p2: G2Point) -> G2Point:
    """Adds two G2 points."""
    return add(p1, p2)


def mul_g2(point: G2Point, scalar: Scalar) -> G2Point:
    """Multiplies a G2 point by a scalar."""
    return multiply(point, scalar)


def negate_g1(point: G1Point) -> G1Point:
    """Negates a G1 point."""
    return neg(point)


def negate_g2(point: G2Point) -> G2Point:
    """Negates a G2 point."""
    return neg(point)


def pairing_check(g1_point: G1Point, g2_point: G2Point) -> GTElement:
    """Computes the pairing e(g1_point, g2_point)."""
    return pairing(g2_point, g1_point)  # Note: py_ecc uses pairing(g2, g1)


def is_valid_g1_point(point: G1Point) -> bool:
    """Checks if a point is a valid G1 point."""
    if is_inf(point):  # Point at infinity is valid
        return True
    return is_on_curve(point, b_g1)


def is_valid_g2_point(point: G2Point) -> bool:
    """Checks if a point is a valid G2 point."""
    if is_inf(point):  # Point at infinity is valid
        return True
    return is_on_curve(point, b_g2)


def is_valid_scalar(scalar: Scalar) -> bool:
    """Checks if a scalar is in the valid range."""
    try:
        s = int(scalar)
        return 0 < s < curve_order
    except (TypeError, ValueError):
        return False


def get_field_order() -> int:
    """Returns the order of the scalar field."""
    return curve_order


def get_field_modulus() -> int:
    """Returns the field modulus p."""
    return field_modulus


# Normalization (for comparison and serialization)
def normalize_g1(point: G1Point) -> Tuple[int, int]:
    """Normalizes a G1 point to affine coordinates."""
    if is_inf(point):
        return (0, 0)
    normalized = normalize(point)
    return (int(normalized[0]), int(normalized[1]))


def normalize_g2(point: G2Point) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    """Normalizes a G2 point to affine coordinates."""
    if is_inf(point):
        return ((0, 0), (0, 0))
    normalized = normalize(point)
    # G2 coordinates are Fp2, so each component is itself a pair
    x_real, x_imag = normalized[0].coeffs
    y_real, y_imag = normalized[1].coeffs
    return ((int(x_real), int(x_imag)), (int(y_real), int(y_imag)))


# BLS12-381 field info for other modules
CURVE_NAME = "BLS12-381"
FIELD_BITS = 381
ORDER_BITS = 255
