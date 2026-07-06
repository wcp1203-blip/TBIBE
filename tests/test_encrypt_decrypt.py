"""
Tests for Encrypt/Decrypt round-trip using the scheme layer and entity wrappers.
"""

import pytest
from tbibe.protocols import setup
from tbibe.entities.wrapper import ICA, KGC, User
from tbibe.scheme.ibe import encrypt, decrypt


def test_encrypt_decrypt_roundtrip():
    pp = setup.setup(128)
    ica = ICA()
    ica.setup(128)

    n = 3
    k = 2
    kgc_result = setup.kgc_setup(pp, n=n, k=k)

    # Prepare KGCs
    kgcs = {i: KGC(i) for i in range(1, n + 1)}
    for kgc in kgcs.values():
        kgc.setup_share(kgc_result) 

    # User workflow
    identity = "eve@example.com"  # public key 
    user = User(identity)
    user.obtain_certificate(ica, set(range(1, n + 1))) 

    # Request partial keys from first k KGCs
    user.request_keys({i: kgcs[i] for i in range(1, k + 1)})
    secret_key = user.reconstruct_secret_key(kgc_result)
    # test integer
    message = b"Test message for TB-IBE"  
    ciphertext = encrypt(pp, identity, message, kgc_result.master_public_value)
    recovered = decrypt(secret_key, ciphertext)

    assert recovered == message


if __name__ == "__main__":
    pytest.main([__file__, "-v"]) 
