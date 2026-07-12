"""
Unit tests for Emura et al. scheme implementation.
"""

import pytest
from tbibe.scheme import emura

def test_emura_end_to_end():
    # 1. Key generation
    mpk, msk = emura.KGC_keygen()
    vk, ik = emura.ICA_keygen()
    
    # 2. Issue Certificate and trapdoor
    identity = "alice@example.com"
    cert, td = emura.ICA_cert(vk, ik, identity)
    
    # 3. KGC issues partial key y2
    y2 = emura.issue_key(cert, mpk, msk, vk)
    assert y2 is not None
    
    # 4. User obtains decryption key sk_ID
    sk_id = emura.obtain_key(y2, td, mpk)
    assert sk_id is not None
    
    # 5. Encryption and Decryption
    message = b"Secret message for Alice"
    ct = emura.encrypt(mpk, identity, message)
    decrypted = emura.decrypt(sk_id, ct)
    
    assert decrypted == message

def test_emura_invalid_signature():
    mpk, msk = emura.KGC_keygen()
    vk, ik = emura.ICA_keygen()
    vk_other, ik_other = emura.ICA_keygen()
    
    identity = "alice@example.com"
    cert, _ = emura.ICA_cert(vk_other, ik_other, identity) # signed with other key
    
    # Should fail verification and return None
    y2 = emura.issue_key(cert, mpk, msk, vk)
    assert y2 is None
