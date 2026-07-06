"""
Codec: Serialization and deserialization of group elements and ciphertexts.

Centralizes all encoding/decoding logic so it doesn't leak into protocol or entity layers.
"""

import json
from typing import Any, Dict, Tuple
from . import backend


def encode_g1_point(point: backend.G1Point) -> Dict[str, str]:
    """Encode a G1 point to JSON-serializable dictionary.
    
    Args:
        point: A G1 point from the pairing backend.
    
    Returns:
        Dict with 'x' and 'y' as hex strings.
    """
    if point == backend.identity_g1():
        return {"x": "0", "y": "0", "is_identity": True}
    
    normalized = backend.normalize_g1(point)
    return {
        "x": hex(normalized[0]),
        "y": hex(normalized[1]),
        "is_identity": False,
    }


def decode_g1_point(encoded: Dict[str, str]) -> backend.G1Point:
    """Decode a G1 point from JSON-serializable dictionary.
    
    Args:
        encoded: Dict from encode_g1_point.
    
    Returns:
        A G1 point.
        
    Raises:
        ValueError: If decoding fails.
    """
    if encoded.get("is_identity"):
        return backend.identity_g1()
    
    try:
        x = int(encoded["x"], 16)
        y = int(encoded["y"], 16)
        point = backend.construct_g1_point(x, y)
        
        if not backend.is_valid_g1_point(point):
            raise ValueError("Invalid G1 point")
        
        return point
    except (KeyError, ValueError) as e:
        raise ValueError(f"Failed to decode G1 point: {e}")


def encode_g2_point(point: backend.G2Point) -> Dict[str, str]:
    """Encode a G2 point to JSON-serializable dictionary.
    
    Args:
        point: A G2 point from the pairing backend.
    
    Returns:
        Dict with components as hex strings.
    """
    if point == backend.identity_g2():
        return {
            "x_real": "0",
            "x_imag": "0",
            "y_real": "0",
            "y_imag": "0",
            "is_identity": True,
        }
    
    normalized = backend.normalize_g2(point)
    # G2 coordinates are Fp2, so each is a tuple (real, imag)
    x_coord, y_coord = normalized
    
    return {
        "x_real": hex(int(x_coord[0]) if isinstance(x_coord, tuple) else x_coord),
        "x_imag": hex(int(x_coord[1]) if isinstance(x_coord, tuple) else 0),
        "y_real": hex(int(y_coord[0]) if isinstance(y_coord, tuple) else y_coord),
        "y_imag": hex(int(y_coord[1]) if isinstance(y_coord, tuple) else 0),
        "is_identity": False,
    }


def decode_g2_point(encoded: Dict[str, str]) -> backend.G2Point:
    """Decode a G2 point from JSON-serializable dictionary.
    
    Args:
        encoded: Dict from encode_g2_point.
    
    Returns:
        A G2 point.
        
    Raises:
        ValueError: If decoding fails.
    """
    if encoded.get("is_identity"):
        return backend.identity_g2()
    
    try:
        x_real = int(encoded["x_real"], 16)
        x_imag = int(encoded["x_imag"], 16)
        y_real = int(encoded["y_real"], 16)
        y_imag = int(encoded["y_imag"], 16)
        
        # Reconstruct Fp2 elements (if needed; py_ecc may handle this)
        # For now, assume the encoding/decoding is direct
        x = (x_real, x_imag)
        y = (y_real, y_imag)
        point = backend.construct_g2_point(x, y)
        
        if not backend.is_valid_g2_point(point):
            raise ValueError("Invalid G2 point")
        
        return point
    except (KeyError, ValueError) as e:
        raise ValueError(f"Failed to decode G2 point: {e}")


def encode_scalar(scalar: backend.Scalar) -> str:
    """Encode a scalar to hex string.
    
    Args:
        scalar: A field element / scalar.
    
    Returns:
        Hex string representation.
    """
    return hex(int(scalar))


def decode_scalar(encoded: str) -> backend.Scalar:
    """Decode a scalar from hex string.
    
    Args:
        encoded: Hex string from encode_scalar.
    
    Returns:
        A scalar.
        
    Raises:
        ValueError: If decoding fails.
    """
    try:
        scalar = int(encoded, 16)
        if not backend.is_valid_scalar(scalar):
            raise ValueError("Scalar out of valid range")
        return scalar
    except (ValueError, TypeError) as e:
        raise ValueError(f"Failed to decode scalar: {e}")


def encode_ciphertext(ciphertext: Any) -> Dict[str, Any]:
    """Encode a Ciphertext to JSON-serializable dictionary.
    
    Args:
        ciphertext: A Ciphertext object from tbibe.types.
    
    Returns:
        Serialized ciphertext.
    """
    from tbibe.types import Ciphertext
    
    if not isinstance(ciphertext, Ciphertext):
        raise TypeError("Expected Ciphertext object")
    
    return {
        "identity": ciphertext.identity,
        "c1": encode_g2_point(ciphertext.c1),
        "c2_placeholder": "GT_ELEMENT",  # GT elements are harder to serialize; placeholder for now
        "pp_curve": ciphertext.pp.curve_id,
    }


def decode_ciphertext(encoded: Dict[str, Any]) -> Any:
    """Decode a Ciphertext from JSON-serializable dictionary.
    
    Args:
        encoded: Dict from encode_ciphertext.
    
    Returns:
        A Ciphertext object.
        
    Raises:
        ValueError: If decoding fails.
    """
    from tbibe.types import Ciphertext, PublicParams
    
    try:
        identity = encoded["identity"]
        c1 = decode_g2_point(encoded["c1"])
        # c2 would need GT serialization; placeholder for now
        c2 = None  # TODO: implement GT serialization
        
        pp = PublicParams(
            curve_id=encoded["pp_curve"],
            hash_fn="sha256_rfc9380",  # Assume default
            security_parameter=128,
        )
        
        return Ciphertext(identity=identity, c1=c1, c2=c2, pp=pp)
    except (KeyError, ValueError) as e:
        raise ValueError(f"Failed to decode Ciphertext: {e}")
