"""
Security, consistency, and boundary tests for the TB-IBE threshold scheme.
"""

import pytest
from tbibe.protocols import setup, certificate, key_issue
from tbibe.entities.wrapper import ICA, KGC, User
from tbibe.scheme.ibe import encrypt, decrypt
from tbibe.pairing import backend, codec
from tbibe.types import PartialKey


def test_adversarial_tampered_partial_key():
    """Theorem 4 / Lemma 1: Tampering with a partial key must be detected."""
    pp = setup.setup(128)
    ica = ICA()
    ica.setup(128)

    n, k = 3, 2
    kgc_result = setup.kgc_setup(pp, n=n, k=k)

    identity = "malicious@example.com"
    cert = certificate.issue_certificate(pp, identity, {1, 2}, ica.keypair)

    # Valid partial key from KGC 1
    pk1 = key_issue.request_partial_key(
        cert,
        1,
        kgc_result.shares[1].value,
        kgc_result.verification_keys[0],  # Placeholder (unused in request)
    )

    # Valid partial key from KGC 2
    pk2 = key_issue.request_partial_key(
        cert,
        2,
        kgc_result.shares[2].value,
        kgc_result.verification_keys[0],
    )

    # Verify both valid partial keys pass verification
    field_order = backend.get_field_order()
    v1 = key_issue.compute_kgc_verification_key(kgc_result.verification_keys, 1, field_order)
    v2 = key_issue.compute_kgc_verification_key(kgc_result.verification_keys, 2, field_order)

    res1 = key_issue.verify_partial_key(pk1, v1, kgc_result.master_public_value)
    res2 = key_issue.verify_partial_key(pk2, v2, kgc_result.master_public_value)
    assert res1.is_valid
    assert res2.is_valid

    # Now tamper with pk1: add generator g1 to make it invalid
    g1 = backend.get_generator_g1()
    tampered_value = backend.add_g1(pk1.value, g1)
    tampered_pk = PartialKey(
        identity=pk1.identity,
        kgc_index=pk1.kgc_index,
        value=tampered_value,
        cert=pk1.cert,
    )

    # Verify the tampered key is rejected
    res_tampered = key_issue.verify_partial_key(tampered_pk, v1, kgc_result.master_public_value)
    assert not res_tampered.is_valid
    assert "pairing check failed" in res_tampered.reason.lower()

    # Verify collect_and_validate_partial_keys raises ValueError when given a tampered key
    with pytest.raises(ValueError, match="failed verification"):
        key_issue.collect_and_validate_partial_keys(
            {1: tampered_pk, 2: pk2},
            kgc_result,
        )


def test_threshold_boundary_reconstruction():
    """Verify threshold boundary: k-1 shares cannot reconstruct, and different k subsets are consistent."""
    pp = setup.setup(128)
    ica = ICA()
    ica.setup(128)

    n, k = 5, 3
    kgc_result = setup.kgc_setup(pp, n=n, k=k)

    identity = "boundary@example.com"
    cert = certificate.issue_certificate(pp, identity, {1, 2, 3, 4, 5}, ica.keypair)

    # Request partial keys from all 5 KGCs
    partial_keys = {}
    for i in range(1, 6):
        partial_keys[i] = key_issue.request_partial_key(
            cert,
            i,
            kgc_result.shares[i].value,
            kgc_result.verification_keys[0],
        )

    # 1. k-1 = 2 shares (should raise ValueError when checking threshold in collection)
    with pytest.raises(ValueError, match="Need at least k=3 partial keys"):
        key_issue.collect_and_validate_partial_keys(
            {1: partial_keys[1], 2: partial_keys[2]},
            kgc_result,
        )

    # 2. Reconstruct with subset S1 = {1, 2, 3} (exactly k)
    sk_s1 = key_issue.reconstruct_secret_key_in_exponent(
        {1: partial_keys[1], 2: partial_keys[2], 3: partial_keys[3]},
        identity,
        pp,
        kgc_result.verification_keys_g1,
    )

    # 3. Reconstruct with subset S2 = {3, 4, 5} (exactly k)
    sk_s2 = key_issue.reconstruct_secret_key_in_exponent(
        {3: partial_keys[3], 4: partial_keys[4], 5: partial_keys[5]},
        identity,
        pp,
        kgc_result.verification_keys_g1,
    )

    # 4. Reconstruct with all 5 shares (above k)
    sk_all = key_issue.reconstruct_secret_key_in_exponent(
        partial_keys,
        identity,
        pp,
        kgc_result.verification_keys_g1,
    )

    # Verify consistency: all valid reconstruction sets must produce the identical key
    norm_s1 = backend.normalize_g1(sk_s1)
    norm_s2 = backend.normalize_g1(sk_s2)
    norm_all = backend.normalize_g1(sk_all)

    assert norm_s1 == norm_s2
    assert norm_s1 == norm_all
    assert norm_s1 != (0, 0)


def test_tampered_certificate_signature():
    """Verify that tampering with the certificate signature causes verification to fail."""
    pp = setup.setup(128)
    ica = ICA()
    ica.setup(128)

    identity = "cert_test@example.com"
    cert = certificate.issue_certificate(pp, identity, {1}, ica.keypair)

    # Verify valid cert entry
    assert certificate.verify_certificate(cert, identity, 1, ica.keypair.public_key)

    # Tamper with signature by changing one byte
    u_1, sigma_1, td_1 = cert.entries[1]
    tampered_sig = bytearray(sigma_1)
    tampered_sig[0] ^= 0xFF
    cert.entries[1] = (u_1, bytes(tampered_sig), td_1)

    # Verify it is now invalid
    assert not certificate.verify_certificate(cert, identity, 1, ica.keypair.public_key)


def test_codec_identity_roundtrip():
    """Test encoding/decoding of group identities and basic elements."""
    # G1 Identity
    id_g1 = backend.identity_g1()
    enc_g1 = codec.encode_g1_point(id_g1)
    assert enc_g1["is_identity"]
    dec_g1 = codec.decode_g1_point(enc_g1)
    assert dec_g1 == id_g1

    # G2 Identity
    id_g2 = backend.identity_g2()
    enc_g2 = codec.encode_g2_point(id_g2)
    assert enc_g2["is_identity"]
    dec_g2 = codec.decode_g2_point(enc_g2)
    assert dec_g2 == id_g2
