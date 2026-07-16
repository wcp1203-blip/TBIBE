"""
Unit tests for Boneh-Boyen-Halevi (BBH) Threshold IBE scheme.
"""

import pytest
from tbibe.scheme import bbh

def test_bbh_end_to_end():
    n = 5
    k = 3
    identity = "alice@example.com"
    message = b"Secret message for Alice"
    
    # 1. Setup
    PK, VK, SK = bbh.setup(n, k)

    # 2. Share generation: temp depends only on (identity, PK), not on the server
    # index, so compute it once and reuse it across all n share_key_gen/share_verify
    # calls instead of letting each one re-derive it independently.
    temp = bbh.compute_temp(identity, PK)
    shares = {}
    for i in range(1, n + 1):
        shares[i] = bbh.share_key_gen(i, SK[i], identity, PK, VK[i], temp=temp)
        # Verify share
        assert bbh.share_verify(identity, shares[i], i, VK, PK, temp=temp) is True

    # 3. Combine k shares
    selected_shares = {i: shares[i] for i in [1, 3, 5]}
    dID = bbh.combine(selected_shares, PK)
    assert dID is not None

    # 4. Encrypt
    ct = bbh.encrypt(PK, identity, message)
    assert bbh.validate_ct(identity, ct, PK) is True

    # 5. Decrypt: caller already validated ct above, so skip re-validating internally.
    decrypted = bbh.decrypt(identity, dID, ct, PK, skip_validation=True)
    assert decrypted == message

def test_bbh_malicious_share():
    n = 5
    k = 3
    identity = "alice@example.com"
    
    PK, VK, SK = bbh.setup(n, k)
    
    # Generate valid shares
    shares = {}
    for i in range(1, n + 1):
        shares[i] = bbh.share_key_gen(i, SK[i], identity, PK, VK[i])
        
    # Introduce a malicious share (tamper with w_i0)
    w_i0, w_i1 = shares[1]
    from tbibe.pairing import backend
    bad_w_i0 = backend.add_g1(w_i0, backend.get_generator_g1())
    malicious_share = (bad_w_i0, w_i1)
    
    # Verify should detect it
    assert bbh.share_verify(identity, malicious_share, 1, VK, PK) is False
    
    # Decryption with a malicious combined key should fail consistency check
    selected_shares = {1: malicious_share, 3: shares[3], 5: shares[5]}
    dID_bad = bbh.combine(selected_shares, PK)
    
    ct = bbh.encrypt(PK, identity, b"Test")
    
    decrypted = bbh.decrypt(identity, dID_bad, ct, PK)
    assert decrypted is None
