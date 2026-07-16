"""
TB-IBE, Emura, and BBH Performance Benchmark Runner.

This script measures the execution times of core cryptographic primitives
and the overall end-to-end protocol operations for TB-IBE, Emura et al.,
and BBH schemes across different (n, k) configurations.
"""

import time
import json
import statistics
from typing import Dict, List, Tuple, Any

from tbibe.protocols import setup as tbibe_setup, certificate as tbibe_cert, key_issue as tbibe_key_issue
from tbibe.entities.wrapper import ICA as TBIBE_ICA, KGC as TBIBE_KGC, User as TBIBE_User
from tbibe.scheme.ibe import encrypt as tbibe_encrypt, decrypt as tbibe_decrypt
from tbibe.pairing import backend, hash_to_group
from tbibe.primitives import signatures

from tbibe.scheme import emura
from tbibe.scheme import bbh

def benchmark_primitives() -> Dict[str, float]:
    print("Running micro-benchmarks for cryptographic primitives...")
    results = {}
    
    # Warm-up
    g1 = backend.get_generator_g1()
    g2 = backend.get_generator_g2()
    r = backend.random_scalar()
    s = backend.random_scalar()
    
    trials_slow = 50
    trials_fast = 500
    
    # 1. G1 Scalar Multiplication (T_e1)
    start = time.perf_counter()
    for _ in range(trials_slow):
        _ = backend.mul_g1(g1, r)
    results["T_e1"] = (time.perf_counter() - start) / trials_slow
    
    # 2. G2 Scalar Multiplication (T_e2)
    start = time.perf_counter()
    for _ in range(trials_slow):
        _ = backend.mul_g2(g2, r)
    results["T_e2"] = (time.perf_counter() - start) / trials_slow
    
    # 3. Pairing computation (T_p)
    start = time.perf_counter()
    for _ in range(trials_slow):
        _ = backend.pairing_check(g1, g2)
    results["T_p"] = (time.perf_counter() - start) / trials_slow

    # 3b. Miller loop only, no final exponentiation (T_ml)
    start = time.perf_counter()
    for _ in range(trials_slow):
        _ = backend.miller_loop_raw(g1, g2)
    results["T_ml"] = (time.perf_counter() - start) / trials_slow

    # 3c. Final exponentiation only (T_fe) -- the part batched pairing checks share
    raw_gt = backend.miller_loop_raw(g1, g2)
    start = time.perf_counter()
    for _ in range(trials_slow):
        _ = backend.finalize_pairing(raw_gt)
    results["T_fe"] = (time.perf_counter() - start) / trials_slow

    # 4. GT Exponentiation (T_eT)
    gt_elem = backend.pairing_check(g1, g2)
    start = time.perf_counter()
    for _ in range(trials_slow):
        _ = gt_elem ** r
    results["T_eT"] = (time.perf_counter() - start) / trials_slow
    
    # 5. Hash to G1 (T_h)
    identity = "test_identity@example.com"
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = hash_to_group.hash_identity_to_g1(identity)
    results["T_h"] = (time.perf_counter() - start) / trials_fast
    
    # 6. G1 Addition (T_s1)
    g1_other = backend.mul_g1(g1, s)
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = backend.add_g1(g1, g1_other)
    results["T_s1"] = (time.perf_counter() - start) / trials_fast
    
    # 7. G2 Addition (T_s2)
    g2_other = backend.mul_g2(g2, s)
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = backend.add_g2(g2, g2_other)
    results["T_s2"] = (time.perf_counter() - start) / trials_fast
    
    # 8. Modular multiplication in Zp (T_m)
    order = backend.get_field_order()
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = (r * s) % order
    results["T_m"] = (time.perf_counter() - start) / trials_fast
    
    # 9. Modular inversion in Zp (T_inv)
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = pow(r, order - 2, order)
    results["T_inv"] = (time.perf_counter() - start) / trials_fast
    
    # 10. Ed25519 Sign and Verify
    sig_scheme = signatures.get_default_scheme()
    priv_key, pub_key = sig_scheme.keygen()
    msg = b"test signature message payload"
    sig = sig_scheme.sign(priv_key, msg)
    
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = sig_scheme.sign(priv_key, msg)
    results["T_sign"] = (time.perf_counter() - start) / trials_fast
    
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = sig_scheme.verify(pub_key, msg, sig)
    results["T_verify"] = (time.perf_counter() - start) / trials_fast

    # 11. Ed25519 Keygen (T_sig_kg)
    start = time.perf_counter()
    for _ in range(trials_fast):
        _ = sig_scheme.keygen()
    results["T_sig_kg"] = (time.perf_counter() - start) / trials_fast
    
    return results

def benchmark_protocols(configs: List[Tuple[int, int]], trials: int = 2) -> Dict[str, List[Dict[str, Any]]]:
    print("Running protocol end-to-end benchmarks...")
    identity = "user@example.com"
    message = b"Hello, TB-IBE!"
    
    results_tbibe = []
    results_emura = []
    results_bbh = []
    
    # Pre-warm/initialize Emura and BBH
    
    for n, k in configs:
        print(f"Benchmarking (n={n}, k={k})...")
        
        # --- TB-IBE Benchmark ---
        tbibe_pp = tbibe_setup.setup(128)
        tbibe_ica = TBIBE_ICA()
        tbibe_ica.setup(128)
        
        tbibe_setup_times = []
        tbibe_cert_times = []
        tbibe_req_times = []
        tbibe_recon_times = []
        tbibe_verify_times = []
        tbibe_enc_times = []
        tbibe_dec_times = []

        for _ in range(trials):
            t0 = time.perf_counter()
            kgc_res = tbibe_setup.kgc_setup(tbibe_pp, n=n, k=k)
            tbibe_setup_times.append(time.perf_counter() - t0)

            kgcs = {i: TBIBE_KGC(i) for i in range(1, n + 1)}
            for kgc in kgcs.values():
                kgc.setup_share(kgc_res)

            user = TBIBE_User(identity)
            t0 = time.perf_counter()
            user.obtain_certificate(tbibe_ica, set(range(1, n + 1)))
            tbibe_cert_times.append(time.perf_counter() - t0)

            target_kgcs = {i: kgcs[i] for i in range(1, k + 1)}
            t0 = time.perf_counter()
            user.request_keys(target_kgcs)
            tbibe_req_times.append(time.perf_counter() - t0)

            # Measured directly (not a T_p-based formula): exercises the actual
            # batched-pairing verify_partial_key() and the cached per-index v_i
            # lookup in collect_and_validate_partial_keys().
            t0 = time.perf_counter()
            tbibe_key_issue.collect_and_validate_partial_keys(user.partial_keys, kgc_res)
            tbibe_verify_times.append(time.perf_counter() - t0)

            t0 = time.perf_counter()
            sk = user.reconstruct_secret_key(kgc_res)
            tbibe_recon_times.append(time.perf_counter() - t0)

            t0 = time.perf_counter()
            ct = tbibe_encrypt(tbibe_pp, identity, message, kgc_res.master_public_value)
            tbibe_enc_times.append(time.perf_counter() - t0)

            t0 = time.perf_counter()
            dec = tbibe_decrypt(sk, ct)
            tbibe_dec_times.append(time.perf_counter() - t0)
            assert dec == message

        mean_extract_unverified = statistics.mean(tbibe_req_times) + statistics.mean(tbibe_recon_times)
        mean_extract_verified = mean_extract_unverified + statistics.mean(tbibe_verify_times)

        results_tbibe.append({
            "n": n,
            "k": k,
            "setup": statistics.mean(tbibe_setup_times),
            "cert": statistics.mean(tbibe_cert_times),
            "extract_unverified": mean_extract_unverified,
            "extract_verified": mean_extract_verified,
            "encrypt": statistics.mean(tbibe_enc_times),
            "decrypt": statistics.mean(tbibe_dec_times),
        })
        
        # --- BBH Benchmark ---
        bbh_setup_times = []
        bbh_extract_unverified_times = []
        bbh_extract_verified_times = []
        bbh_enc_times = []
        bbh_dec_times = []
        
        for _ in range(trials):
            t0 = time.perf_counter()
            PK, VK, SK = bbh.setup(n, k)
            bbh_setup_times.append(time.perf_counter() - t0)

            # temp = g1_alpha^H(ID) * h1 depends only on (identity, PK), not on the
            # server index, so it is computed once per trial and reused across every
            # share_key_gen/share_verify call below instead of being re-derived k times.
            temp = bbh.compute_temp(identity, PK)

            # Unverified Share Generation + Combine
            t0 = time.perf_counter()
            shares = {}
            for i in range(1, k + 1):
                shares[i] = bbh.share_key_gen(i, SK[i], identity, PK, VK[i], temp=temp)
            dID = bbh.combine(shares, PK)
            bbh_extract_unverified_times.append(time.perf_counter() - t0)

            # Verified Share Gen + Verify + Combine
            t0 = time.perf_counter()
            shares_v = {}
            for i in range(1, k + 1):
                shares_v[i] = bbh.share_key_gen(i, SK[i], identity, PK, VK[i], temp=temp)
                # Verify share
                valid = bbh.share_verify(identity, shares_v[i], i, VK, PK, temp=temp)
                assert valid is True
            dID_v = bbh.combine(shares_v, PK)
            bbh_extract_verified_times.append(time.perf_counter() - t0)
            
            t0 = time.perf_counter()
            ct_bbh = bbh.encrypt(PK, identity, message)
            bbh_enc_times.append(time.perf_counter() - t0)
            
            t0 = time.perf_counter()
            dec_bbh = bbh.decrypt(identity, dID_v, ct_bbh, PK)
            bbh_dec_times.append(time.perf_counter() - t0)
            assert dec_bbh == message
            
        results_bbh.append({
            "n": n,
            "k": k,
            "setup": statistics.mean(bbh_setup_times),
            "extract_unverified": statistics.mean(bbh_extract_unverified_times),
            "extract_verified": statistics.mean(bbh_extract_verified_times),
            "encrypt": statistics.mean(bbh_enc_times),
            "decrypt": statistics.mean(bbh_dec_times),
        })
        
        # --- Emura et al. (Baseline, independent of n and k, but scaled ICA.Cert with n) ---
        emura_setup_times = []
        emura_cert_times = []
        emura_extract_times = []
        emura_enc_times = []
        emura_dec_times = []
        
        for _ in range(trials):
            t0 = time.perf_counter()
            mpk, msk = emura.KGC_keygen()
            vk, ik = emura.ICA_keygen()
            emura_setup_times.append(time.perf_counter() - t0)
            
            t0 = time.perf_counter()
            # Simulate cert generation for n KGCs
            for _ in range(n):
                cert, td = emura.ICA_cert(vk, ik, identity)
            emura_cert_times.append(time.perf_counter() - t0)
            
            t0 = time.perf_counter()
            # Key extraction (Issue + Obtain)
            y2 = emura.issue_key(cert, mpk, msk, vk)
            sk_id = emura.obtain_key(y2, td, mpk)
            emura_extract_times.append(time.perf_counter() - t0)
            
            t0 = time.perf_counter()
            ct_em = emura.encrypt(mpk, identity, message)
            emura_enc_times.append(time.perf_counter() - t0)
            
            t0 = time.perf_counter()
            dec_em = emura.decrypt(sk_id, ct_em)
            emura_dec_times.append(time.perf_counter() - t0)
            assert dec_em == message
            
        results_emura.append({
            "n": n,
            "k": k,
            "setup": statistics.mean(emura_setup_times),
            "cert": statistics.mean(emura_cert_times),
            "extract": statistics.mean(emura_extract_times),
            "encrypt": statistics.mean(emura_enc_times),
            "decrypt": statistics.mean(emura_dec_times),
        })
        
    return {
        "tbibe": results_tbibe,
        "bbh": results_bbh,
        "emura": results_emura
    }

def print_markdown_results(primitive_res: Dict[str, float], protocol_res: Dict[str, List[Dict[str, Any]]]):
    print("\n" + "="*40 + "\nBENCHMARK RESULTS (MARKDOWN)\n" + "="*40)
    
    print("\n### Table 3: Micro-benchmark Results (in milliseconds)")
    print("| Operation | Symbol | Average Time (ms) | Description |")
    print("| :--- | :---: | :---: | :--- |")
    for op, val in primitive_res.items():
        print(f"| {op} | ${op}$ | {val * 1000:.2f} ms | Measured primitive |")
        
    print("\n### Table 5: Protocol End-to-End Execution Times (in milliseconds)")
    print("| Scheme | $n$ | $k$ | Setup (ms) | Cert (ms) | Extract (unverified) (ms) | Extract (verified) (ms) | Encrypt (ms) | Decrypt (ms) |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    
    tbibe_res = protocol_res["tbibe"]
    bbh_res = protocol_res["bbh"]
    emura_res = protocol_res["emura"]
    
    for tb, bh, em in zip(tbibe_res, bbh_res, emura_res):
        n, k = tb["n"], tb["k"]
        print(f"| **TB-IBE** | {n} | {k} | {tb['setup']*1000:.2f} | {tb['cert']*1000:.2f} | {tb['extract_unverified']*1000:.2f} | {tb['extract_verified']*1000:.2f} | {tb['encrypt']*1000:.2f} | {tb['decrypt']*1000:.2f} |")
        print(f"| **BBH** | {n} | {k} | {bh['setup']*1000:.2f} | N/A | {bh['extract_unverified']*1000:.2f} | {bh['extract_verified']*1000:.2f} | {bh['encrypt']*1000:.2f} | {bh['decrypt']*1000:.2f} |")
        print(f"| **Emura** | {n} | {k} | {em['setup']*1000:.2f} | {em['cert']*1000:.2f} | {em['extract']*1000:.2f} | {em['extract']*1000:.2f} | {em['encrypt']*1000:.2f} | {em['decrypt']*1000:.2f} |")
        print("|" + "---" * 9 + "|")

if __name__ == "__main__":
    prim_res = benchmark_primitives()
    configs = [(3, 2), (3, 3), (5, 3), (5, 5), (7, 4), (7, 7), (10, 5), (10, 10)]
    prot_res = benchmark_protocols(configs, trials=2)
    
    raw_data = {
        "primitives": prim_res,
        "protocols": prot_res
    }
    with open("benchmark_results.json", "w") as f:
        json.dump(raw_data, f, indent=4)
        
    print_markdown_results(prim_res, prot_res)
    print("\nRaw data saved to benchmark_results.json")
