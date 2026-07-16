# Section VI: Performance Analysis

In this section, we evaluate the performance of our proposed Threshold Blind Identity-Based Encryption (TB-IBE) scheme. We first present a qualitative functional comparison against existing blind IBE schemes. We then analyze the theoretical cryptographic complexity and communication/storage overhead, followed by concrete experimental results obtained from a Python-based implementation using the `py_ecc` library on BLS12-381 curves.

## A. Functional Comparison

We compare our scheme with three representative blind IBE schemes: the foundational Blind IBE scheme by Green and Hohenberger (GH-07) [1], the Blind IBE with Certified Identities scheme by Emura et al. (E-17 / E-22) [2], and the BBH Threshold IBE scheme [3]. As summarized in Table 1, TB-IBE and BBH are the only constructions that achieve a threshold decentralized authority structure, making them resilient to key-escrow issues and coalition attacks, while providing public share verifiability and decryption consistency.

We explicitly recognize BBH as the precursor concept for "Key Generation Consistency" and unconditional decryption consistency.

### Table 1: Functional Comparison of Blind IBE Schemes
| Feature | Green-Hohenberger (GH-07) [1] | Emura et al. (E-17) [2] | BBH Threshold IBE [3] | TB-IBE (This Work) |
| :--- | :---: | :---: | :---: | :---: |
| **Authority Structure** | Single PKG | Single KGC + ICA | $n$ Servers (Threshold $k$) | $n$ KGCs + ICA (Threshold $k$) |
| **Escrow-free Setup** | No (PKG knows MSK) | Yes (Separated ICA & KGC) | Yes (Trusted-dealer at generation, escrow-free thereafter) | Yes ($<k$ KGC coalition cannot decrypt) |
| **Identity Blindness** | Yes (Blind extraction) | Yes (KGC does not learn ID) | Yes (Individual server does not learn ID) | Yes (Individual KGC does not learn ID) |
| **Public Share Verifiability** | N/A | N/A | Yes ($3 T_{ml} + T_{fe}$ per share) | Yes ($2 T_{ml} + T_{fe}$ per share) |
| **Decryption Correctness** | Yes | Yes | Yes | Yes |
| **Decryption Consistency (Theorem 4)** | N/A | N/A | Yes (Unconditional, via re-verification) | Yes (Unconditional, via share verifiability) |
| **Security Model** | IND-ANON-CPA | IND-ANON-CPA / KGC / ICA | IND-ANON-CPA | IND-ANON-CPA / KGC / ICA |
| **Hard Assumption** | DBDH | DBDH | DBDH | DBDH |

---

## B. Theoretical Complexity Analysis

Table 2 compares the theoretical computational complexity of Setup, Key Extraction (or ObtainKey), Encryption, and Decryption. Let $T_{e,1}$, $T_{e,2}$, and $T_{e,T}$ denote the scalar multiplication/exponentiation times in $\mathbb{G}_1$, $\mathbb{G}_2$, and $\mathbb{G}_T$, respectively. Let $T_p$ represent a full pairing computation, $T_h$ the hash-to-curve time, $T_{s,1}$, $T_{s,2}$ the group additions in $\mathbb{G}_1$ and $\mathbb{G}_2$, $T_m$ modular multiplications in $\mathbb{Z}_p$, and $T_{inv}$ the modular inversion time. $T_{sign}$ and $T_{verify}$ denote the signature operations. $\mathbb{G}_T$ multiplication/division ($T_g$) is omitted from the table as its cost ($< 0.1$ ms) is negligible relative to all other primitives.

**Splitting the pairing into Miller loop and final exponentiation.** A pairing $T_p$ is computed as a Miller loop followed by a final exponentiation, $T_p = T_{ml} + T_{fe}$. Final exponentiation is the dominant share of $T_p$ (Table 3), and — critically — it is a group homomorphism over $\mathbb{G}_T$'s multiplication: $\text{finalExp}(a) \cdot \text{finalExp}(b) = \text{finalExp}(a \cdot b)$. This means that when a *single* verification equation is a product of several pairings (e.g. $e(A,B)\cdot e(C,D) \overset{?}{=} e(E,F)$, rewritten as $e(A,B)\cdot e(C,D) \cdot e(E,F)^{-1} \overset{?}{=} 1$), all of its Miller loops can be combined and only **one** final exponentiation is needed, instead of one per pairing. Our implementation applies this to every verification equation that is checked as a single relation (TB-IBE's `verify_partial_key`, BBH's `share_verify` and `validate_ct`, and BBH `decrypt`'s internal checks). We do **not** fuse two independently-meaningful equations into one shared final exponentiation (e.g. ValidateCT and the consistency check inside BBH `decrypt` remain separate calls) — doing so would let an adversary craft inputs where two individually-false equations cancel out in the combined product, silently defeating both checks at once. Table 2 below reflects this: rows use $m \cdot T_{ml} + T_{fe}$ for an $m$-term equation instead of $m \cdot T_p$.

**A second, unrelated finding while implementing the above: `py_ecc` itself exposes two ways to compute a final exponentiation, and our own single-pairing calls (`pairing_check`, used by TB-IBE/Emura's Encrypt/Decrypt and BBH's Setup) had been using the slower one.** `py_ecc.optimized_bls12_381`'s combined `pairing()`/`miller_loop(..., final_exponentiate=True)` raises the Miller loop output to the full exponent $(p^{12}-1)/r$ directly via generic exponentiation. The library separately exposes a standalone `final_exponentiate()`, which computes the *same* value via the standard easy-part (cheap Frobenius maps, via a precomputed table) / hard-part (a much smaller exponent) decomposition, and is roughly **2.7× faster** for a bit-for-bit identical result — this is a correctness-preserving library-usage fix, not a new algorithm. We rewired `pairing_check()` to go through this faster path (`miller_loop` with `final_exponentiate=False`, then the standalone `final_exponentiate()`), so $T_p$ now equals $T_{ml}+T_{fe}$ (Table 3) and every remaining single-pairing call in all three schemes — not just the batched multi-pairing checks — benefits. This is folded into all figures below; it is the single largest contributor to the revised numbers in Table 5.

For our scheme and BBH, $n$ is the total number of KGCs/servers and $k$ is the threshold. In TB-IBE and BBH, we analyze the key extraction cost under two settings:
1. **Unverified Mode**: The user skips the share verification step and directly reconstructs the key in the exponent. While faster, this mode lacks resilience to malicious authority attacks and does not satisfy consistency.
2. **Verified Mode (Standard)**: The user verifies all $k$ shares before reconstruction to enforce decryption consistency and prevent malicious share injection. This adds $k \cdot (2 T_{ml} + T_{fe})$ overhead for TB-IBE and $k \cdot (3 T_{ml} + T_{fe})$ overhead for BBH (see the batching discussion above).

### Table 2: Theoretical Computational Complexity
| Scheme | Setup | Key Extraction / ObtainKey | Encryption | Decryption |
| :--- | :--- | :--- | :--- | :--- |
| **GH-07** | $1 \cdot T_{e,1}$ | $2 \cdot T_{e,1}$ | $2 \cdot T_{e,1} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $2 \cdot T_p$ |
| **E-17** | $1 \cdot T_{e,2} + T_{sig.kg}$ | $2 \cdot T_{e,1} + 1 \cdot T_{s,1} + T_{sign} + T_{verify}$ | $2 \cdot T_{e,1} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $2 \cdot T_p$ |
| **E-17 (Asymmetric)** | $1 \cdot T_{e,2} + 1 \cdot T_{e,1} + T_{sig.kg}$ | $3 \cdot T_{e,1} + 2 \cdot T_{s,1} + T_{sign} + T_{verify}$ | $1 \cdot T_h + 1 \cdot T_{e,2} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $1 \cdot T_p$ |
| **BBH** | $(2n+1)T_{e,1} + n T_{e,2} + T_p$† | **Unverified**: $3k \cdot T_{e,1} + 2k \cdot T_{e,2} + (3k-1)T_{s,1} + (k-1)T_{s,2}$ <br> **Verified**: $\text{Unverified} + k \cdot (3 T_{ml} + T_{fe})$ | $T_{e,T} + T_{e,2} + 2 \cdot T_{e,1} + T_{s,1}$‡ | $6 \cdot T_{ml} + 3 \cdot T_{fe}$§ |
| **TB-IBE** | $(n+k)(T_{e,1} + T_{e,2}) + T_{sig.kg}$¶ | **Unverified**: $3k \cdot T_{e,1} + (2k-2)T_{s,1} + k \cdot T_{inv}$ <br> **Verified**: $\text{Unverified} + k \cdot (2 T_{ml} + T_{fe})$ | $1 \cdot T_h + 1 \cdot T_{e,2} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $1 \cdot T_p$ |

†BBH Setup includes a one-time precomputation of $e(g_{1,\alpha}, g_{2,\text{base}})$ which is cached and reused by Encrypt and Decrypt (both the fully-reduced value for Encrypt's GT exponentiation, and the raw pre-final-exponentiation Miller loop output so Decrypt's consistency check can fold it into its own single final exponentiation at no extra pairing cost).

‡BBH Encrypt assumes the pairing constant $e(g_{1,\alpha}, g_{2,\text{base}})$ has been precomputed during Setup and cached. The $T_{e,T}$ accounts for the GT exponentiation $\text{pairing\_const}^s$, and $T_{e,2}$ accounts for computing $B = g_{2,\text{base}}^s \in \mathbb{G}_2$.

§BBH Decrypt performs three separate verification/derivation steps — ValidateCT (2 pairing terms), the consistency check (2 pairing terms, one reusing the cached raw constant from Setup at no cost), and the session-key ratio $e(w_0,B)/e(C_1,w_1)$ (2 pairing terms) — each batched into its own single final exponentiation. This gives $6 T_{ml} + 3 T_{fe}$ total, down from $6 \cdot T_p = 6 T_{ml} + 6 T_{fe}$ for six independent pairings. The three steps are kept as separate final exponentiations rather than fused into one, for the soundness reason given above. `decrypt()` also accepts an optional `skip_validation` flag: if the caller has already validated the ciphertext with `validate_ct()`, ValidateCT's $2 T_{ml} + T_{fe}$ can be skipped entirely rather than repeated.

¶TB-IBE Setup's DKG additionally precomputes each of the $n$ parties' verification keys $v_i \in \mathbb{G}_2$ and $w_i \in \mathbb{G}_1$ up front (one $T_{e,2}$ and one $T_{e,1}$ per party), rather than leaving every subsequent user's key verification/reconstruction to re-derive them from the $k$ public polynomial commitments via $O(k)$ group operations per party. This trades a one-time $n(T_{e,1}+T_{e,2})$ Setup cost for an $O(1)$-per-party lookup on every later key request; see the amortization discussion in Section F for the break-even point.

TB-IBE and the asymmetric Emura scheme achieve identical decryption complexity ($1 \cdot T_p$), while BBH's decryption complexity of $6 T_{ml} + 3 T_{fe}$ remains substantially higher than a single pairing, though the gap versus the pre-optimization $6 \cdot T_p$ figure has narrowed considerably now that each of its three checks shares one final exponentiation instead of paying for two.

*Note: Table 2 lists the dominant cryptographic operations for each phase. The accuracy of the formula-derived predictions varies by scheme and phase:*

- *For **Emura** (all phases) and **BBH Encrypt**, the formula predictions match measured values within **3–9%**, confirming that the dominant primitives account for nearly all execution time.*
- *For **TB-IBE Setup**, predictions (including the new $n(T_{e,1}+T_{e,2})$ term) fall within **5–10%** of measured values across all $(n, k)$ configurations.*
- *For **TB-IBE Extract (unverified)**, the formula tracks measured values within roughly **10%** across all tested thresholds — closer than before the verification-key caching change (¶), since the previously-hidden $O(k^2)$ recomputation of $w_i$ during trapdoor removal is now an $O(k)$ cache lookup, bringing the implementation closer to the formula's asymptotic term count.*
- *For **BBH Extract (unverified)**, the formula still over-predicts moderately at small $k$, because the implementation exploits point-accumulation shortcuts during Lagrange combination that are not reflected in the asymptotic term count.*
- *For **BBH Decrypt** and **TB-IBE Verified Extraction**, the new $T_{ml}/T_{fe}$-based formulas match Table 5's directly-measured values within **5–12%** — both are now measured directly (not formula-derived), which Table 5 marks explicitly.*

*These discrepancies are implementation-specific and do not affect the relative complexity comparisons between schemes.*

**Revisiting the "33% reduction" claim.** Before batching final exponentiations, TB-IBE's per-share verification cost ($2 T_p$) was $33\%$ cheaper than BBH's ($3 T_p$), since both scaled linearly in the number of pairings. After batching, each share pays only **one** shared final exponentiation regardless of whether the underlying equation has 2 terms (TB-IBE) or 3 (BBH) — so the gap shrinks to just the difference of one Miller loop: $2T_{ml}+T_{fe}$ vs. $3T_{ml}+T_{fe}$. Using the measured values in Table 3, this is a **$\approx 17\%$** reduction (TB-IBE $\approx 358$ ms/share vs. BBH $\approx 431$ ms/share), confirmed directly by Table 5 ($\approx 355$ ms/share vs. $\approx 431$ ms/share at $n=k=10$). The final-exponentiation batching therefore *narrows* TB-IBE's structural advantage over BBH in per-share verification cost, even though it makes both schemes faster in absolute terms.

---

## C. Primitive Micro-benchmarks

To evaluate the concrete execution time, we benchmarked the cryptographic primitives using the `py_ecc` Python library on the target commodity CPU. The results, averaged over 500 iterations for fast operations and 50 iterations for slow operations, are presented in Table 3.

### Table 3: Micro-benchmark Results for Cryptographic Primitives (BLS12-381)
| Operation | Symbol | Average Time (ms) | Description |
| :--- | :---: | :---: | :--- |
| **G1 Base Scalar Multiplication** | $T_{e,1}$ | 14.30 ms | Scalar multiplication in $\mathbb{G}_1$ |
| **G2 Base Scalar Multiplication** | $T_{e,2}$ | 59.43 ms | Scalar multiplication in $\mathbb{G}_2$ |
| **Bilinear Pairing** | $T_p$ | 293.08 ms | Full pairing computation $e(P, Q)$ (Miller loop + optimized final exponentiation) |
| **Miller Loop only** | $T_{ml}$ | 73.54 ms | Pairing without final exponentiation; the part batched pairing checks pay once per term |
| **Final Exponentiation only** | $T_{fe}$ | 217.32 ms | The dominant, shareable part of $T_p$; batched equality checks pay this once per equation instead of once per pairing |
| **GT Exponentiation** | $T_{e,T}$ | 40.79 ms | Exponentiation in target group $\mathbb{G}_T$ |
| **Hash-to-G1** | $T_h$ | 2.93 ms | Hashing identity string into $\mathbb{G}_1$ |
| **G1 Addition** | $T_{s,1}$ | 0.03 ms | Point addition in $\mathbb{G}_1$ |
| **G2 Addition** | $T_{s,2}$ | 0.16 ms | Point addition in $\mathbb{G}_2$ |
| **Modular Inverse** | $T_{inv}$ | 0.20 ms | Modular inversion in scalar field $\mathbb{Z}_p$ |
| **Modular Multiplication** | $T_m$ | < 0.01 ms | Modular multiplication in $\mathbb{Z}_p$ |
| **Ed25519 Signing** | $T_{sign}$ | 0.07 ms | Ed25519 signature generation |
| **Ed25519 Verification** | $T_{verify}$ | 0.20 ms | Ed25519 signature verification |
| **Ed25519 Keygen** | $T_{sig.kg}$ | 0.08 ms | Ed25519 key generation |

*Note: $T_p \approx T_{ml} + T_{fe}$ (73.54 + 217.32 = 290.86 ms vs. 293.08 ms measured for $T_p$ directly, within measurement noise) because `pairing_check()` is now implemented exactly as that composition (see Section B) — this is a change from an earlier revision of this benchmark, where $T_p$ was measured at $\approx 765$ ms because `pairing_check()` still went through `py_ecc`'s slower built-in final-exponentiation path. That earlier $\approx 765$ ms figure is kept nowhere else in this report; all tables here reflect the corrected, faster path.*

*Note: $\mathbb{G}_T$ multiplication and division operations were measured at $< 0.1$ ms and are omitted from the table and from Table 2 formulas as they are negligible relative to all other operations.*

---

## D. Communication and Storage Overhead

We compare the communication and storage overhead of the key and ciphertext sizes. For a standard security level, we assume BLS12-381 curves where a compressed $\mathbb{G}_1$ element is 48 bytes, a compressed $\mathbb{G}_2$ element is 96 bytes, and an uncompressed $\mathbb{G}_T$ element is 576 bytes. Scalars in $\mathbb{Z}_p$ are 32 bytes, and Ed25519 signatures are 64 bytes.

Under the asymmetric Type-3 conversion, the Emura scheme requires a double public key $(Y, Y') \in \mathbb{G}_2 \times \mathbb{G}_1$ to resolve group mismatch in asymmetric settings, adding $48$ bytes of public parameters storage overhead. For BBH, the public parameter size includes $(v_1, \dots, v_n) \in \mathbb{G}_1^n$, leading to an $n$-linear storage cost.

### Table 4: Key and Ciphertext Size Comparisons (in bytes)
| Scheme | User Secret Key ($sk_{ID}$) | Ciphertext Size | Key Components | Ciphertext Components | Public Param Overhead |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **GH-07** [1] | 48 B | 720 B | $1 \cdot \mathbb{G}_1$ | $1 \cdot \mathbb{G}_1 + 1 \cdot \mathbb{G}_2 + 1 \cdot \mathbb{G}_T$ | - |
| **E-17** [2] | 48 B | 720 B | $1 \cdot \mathbb{G}_1$ | $1 \cdot \mathbb{G}_1 + 1 \cdot \mathbb{G}_2 + 1 \cdot \mathbb{G}_T$ | - |
| **E-17 (Asymmetric)** | 48 B | 672 B | $1 \cdot \mathbb{G}_1$ | $1 \cdot \mathbb{G}_2 + 1 \cdot \mathbb{G}_T$ | $+1 \cdot \mathbb{G}_1$ (Double MPK) |
| **BBH** [3] | 144 B | 672 B | $1 \cdot \mathbb{G}_1 + 1 \cdot \mathbb{G}_2$ | $1 \cdot \mathbb{G}_2 + 1 \cdot \mathbb{G}_T$ | $+n \cdot \mathbb{G}_1$ (Verification Keys) |
| **TB-IBE** | 48 B | **672 B** | $1 \cdot \mathbb{G}_1$ | $1 \cdot \mathbb{G}_2 + 1 \cdot \mathbb{G}_T$ | - |

---

## E. Experimental Evaluation of Protocol Phases

We simulated the execution of the entire protocol workflow for varying configurations of KGCs ($n$) and thresholds ($k$), where $n \in [3, 10]$ and $k \in [2, n]$. Table 5 reports the average execution times for key components under select setups, showing both the unverified and verified key extraction modes for TB-IBE, BBH, and Emura.

**Methodological notes on Table 5:**
- **TB-IBE Verified Extraction** is now measured directly: the benchmark calls `key_issue.collect_and_validate_partial_keys()` on the actual partial keys obtained in the same trial, exercising the real batched-pairing `verify_partial_key()` and the cached per-index $v_i$ lookup, instead of adding a $2k \cdot T_p$ formula estimate on top of the unverified measurement (as in the prior revision of this report). Every column in Table 5 is now an independent, direct measurement.
- **Emura Cert** cost scales with $n$ because, for fair comparison, our benchmark generates $n$ independent blind tokens (one per target KGC) even though Emura's original single-KGC architecture would only require one. This simulates the workload an Emura-based system would incur if extended to interact with $n$ authorities.
- **Emura Extract (verified) = Extract (unverified)** because the Emura scheme has no share verification mechanism (Table 1 marks Public Share Verifiability as N/A). Both columns are shown for tabular consistency.
- **BBH share generation/verification** reuses one precomputed `temp` value per trial across all $k$ `share_key_gen`/`share_verify` calls for the same identity, instead of re-deriving it from scratch on every call.

### Table 5: Protocol Phase Execution Times (in milliseconds)
| Scheme | $n$ | $k$ | Setup (ms) | Cert (ms) | Extract (unverified) (ms) | Extract (verified) (ms) | Encrypt (ms) | Decrypt (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **TB-IBE** | 3 | 2 | 368.79 | 45.85 | 68.97 | 789.61 | 391.93 | 285.32 |
| **BBH** | 3 | 2 | 612.12 | N/A | 221.29 | 1,081.31 | 129.35 | 1,075.41 |
| **Emura** | 3 | 2 | 74.17 | 50.78‡ | 28.80 | 28.80¶ | 388.48 | 284.44 |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 3 | 3 | 436.99 | 45.63 | 100.05 | 1,183.81 | 395.33 | 288.66 |
| **BBH** | 3 | 3 | 596.57 | N/A | 301.47 | 1,600.68 | 124.71 | 1,087.87 |
| **Emura** | 3 | 3 | 73.97 | 50.78‡ | 28.70 | 28.70¶ | 390.86 | 285.07 |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 5 | 3 | 575.88 | 73.69 | 100.10 | 1,175.20 | 385.78 | 284.36 |
| **BBH** | 5 | 3 | 755.82 | N/A | 302.11 | 1,620.85 | 136.07 | 1,104.88 |
| **Emura** | 5 | 3 | 75.57 | 84.94‡ | 28.29 | 28.29¶ | 388.52 | 302.22 |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 5 | 5 | 763.44 | 80.29 | 170.46 | 1,962.15 | 386.88 | 283.83 |
| **BBH** | 5 | 5 | 751.78 | N/A | 535.17 | 2,697.40 | 129.14 | 1,082.55 |
| **Emura** | 5 | 5 | 72.72 | 86.24‡ | 28.15 | 28.15¶ | 385.19 | 284.10 |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 7 | 4 | 810.56 | 105.21 | 140.90 | 1,579.05 | 382.91 | 284.76 |
| **BBH** | 7 | 4 | 895.52 | N/A | 448.55 | 2,171.41 | 128.32 | 1,090.22 |
| **Emura** | 7 | 4 | 74.34 | 119.84‡ | 27.44 | 27.44¶ | 383.84 | 285.37 |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 7 | 7 | 1,023.70 | 101.67 | 241.92 | 2,747.61 | 388.00 | 286.33 |
| **BBH** | 7 | 7 | 892.58 | N/A | 756.74 | 3,772.82 | 125.88 | 1,088.95 |
| **Emura** | 7 | 7 | 73.35 | 119.84‡ | 27.93 | 27.93¶ | 386.37 | 283.23 |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 10 | 5 | 1,103.17 | 146.78 | 171.73 | 1,973.53 | 388.97 | 289.59 |
| **BBH** | 10 | 5 | 1,131.62 | N/A | 525.06 | 2,683.14 | 123.57 | 1,083.37 |
| **Emura** | 10 | 5 | 72.65 | 168.58‡ | 27.48 | 27.48¶ | 391.09 | 285.15 |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 10 | 10 | 1,449.33 | 152.33 | 355.10 | 3,910.16 | 387.83 | 282.52 |
| **BBH** | 10 | 10 | 1,110.98 | N/A | 1,133.62 | 5,408.50 | 132.28 | 1,088.44 |
| **Emura** | 10 | 10 | 72.16 | 172.26‡ | 27.57 | 27.57¶ | 384.36 | 283.51 |

‡Emura Cert cost scales with $n$ because the benchmark generates $n$ blind tokens for fair comparison; Emura's original single-KGC architecture requires only one.
¶Emura has no share verification mechanism; verified = unverified.

---

## F. Observations and Discussion

1. **Setup Phase Cost**:
   - TB-IBE's DKG setup now precomputes verification keys for every one of the $n$ parties (not just the $k$ polynomial commitment coefficients), so measured cost scales with **both** $n$ and $k$: it fits $\approx 74 \cdot n + 73 \cdot k$ ms (vs. $\approx 72.9 \cdot k$ ms before this change added the $n$-dependent term). This is a deliberate trade, detailed in point 3 below: setup pays a one-time $O(n)$ cost so that every subsequent user's key verification/reconstruction is $O(1)$ per share instead of $O(k)$.
   - BBH uses a trusted-dealer setup that is computationally heavier at small $n$: it includes $(2n+1)$ $\mathbb{G}_1$ scalar multiplications, $n$ $\mathbb{G}_2$ scalar multiplications, and one pairing precomputation $e(g_{1,\alpha}, g_{2,\text{base}})$ (both the reduced value and its raw pre-final-exponentiation form, cached for Encrypt/Decrypt). With $T_p$ now $\approx 293$ ms (down from $\approx 765$ ms, see Section B), the fixed pairing precomputation is a much smaller fraction of BBH's setup cost, so its measured cost now scales more linearly with $n$ ($\approx 75 \cdot n + 350$ ms) and is now comparable in magnitude to TB-IBE's setup at matching $(n,k)$, rather than several times larger as before.
   - Emura has a constant setup cost ($\approx 73$ ms) representing a single KGC initialization, unaffected by either change since its setup does no pairing at all.
2. **Certification Phase Cost**:
   - TB-IBE and Emura require generating certificates. For TB-IBE, $n$ certificates are generated (one per KGC). For Emura, the original scheme requires only one certificate for its single KGC; however, our benchmark generates $n$ certificates for fair workload comparison, resulting in costs that scale linearly with $n$ ($\approx 17$ ms/KGC, unchanged from before since certificate issuance does not use pairings).
   - BBH does not require an ICA certification phase, as it is a standard (non-blind) threshold IBE scheme.
3. **Key Extraction & Reconstruction (ObtainKey)**:
   - **Without Verification (Unverified Mode)**: Reconstruction is efficient in TB-IBE and Emura via fast scalar operations. BBH requires $k$ server share evaluations and Lagrange combines, which take longer due to multiple G1 and G2 scalar multiplications per share; reusing one precomputed `temp` value across all $k$ calls (rather than re-deriving it per share) keeps this from growing faster than linearly in $k$.
   - **With Verification (Verified Mode)**, now directly measured rather than formula-estimated: BBH's per-share verification cost is $\approx 431$ ms/share (e.g. $(2683.14-525.06)/5 \approx 431.6$ ms at $n=10,k=5$), while TB-IBE's is $\approx 355$–$365$ ms/share (e.g. $(3910.16-355.10)/10 \approx 355.5$ ms at $n=k=10$) — a **$\approx 17\%$ reduction**, versus the $33\%$ figure reported before final-exponentiation batching. As derived in Section B, batching means each share now pays one shared final exponentiation regardless of whether the underlying equation has 2 terms (TB-IBE) or 3 (BBH), so the gap shrinks to the cost of one extra Miller loop ($\approx 74$ ms) rather than a full extra pairing ($\approx 293$ ms). This is a case where an implementation-level optimization (shared final exponentiation) *narrows* — without eliminating — a structural advantage the original design claimed.
   - Separately, verification-key caching (Section B, footnote ¶) means this per-share cost is now paid identically by every user regardless of request order, rather than being an $O(k)$ recomputation repeated on every single request; see the amortization example below.
   - **Amortization example for the setup/extraction trade-off ($n=k=10$)**: TB-IBE Setup increased by $\approx 718$ ms relative to the pre-caching implementation (one-time $n(T_{e,1}+T_{e,2})$ term), while per-user verification-key work (the $v_i$/$w_i$ lookups inside `collect_and_validate_partial_keys`/`reconstruct_secret_key_in_exponent`) dropped from $\approx 237$ ms/user (recomputing $k=10$ commitment-based keys from scratch) to $< 0.01$ ms/user (direct dictionary lookup). The one-time Setup cost is recovered after $\approx 718 / 237 \approx 3$ users; every user thereafter gets the full $\approx 237$ ms/user saving with no further Setup overhead. For a KGC infrastructure meant to serve many users — the scenario a threshold KGC system is built for — this is a strict win; a single-user microbenchmark (as isolated Setup/Extract rows in Table 5 necessarily are) cannot show the amortized benefit directly.
4. **Encryption and Decryption Efficiency**:
   - **Encryption**: TB-IBE and Emura Encrypt now take $\approx 383$–$395$ ms (down from $\approx 850$–$930$ ms), since both are dominated by one online pairing computation and $T_p$ itself dropped from $\approx 765$ ms to $\approx 293$ ms. BBH Encrypt remains fastest ($\approx 124$–$136$ ms) because its pairing constant is precomputed during Setup and cached, avoiding any online pairing; the formula prediction $T_{e,T} + T_{e,2} + 2T_{e,1} + T_{s,1} \approx 129$ ms (using the updated Table 3 values) still closely matches the measured average.
   - **Decryption**: TB-IBE and Emura decryption require a single pairing operation, now $\approx 283$–$302$ ms (down from $\approx 750$ ms). BBH Decrypt performs the equivalent of 6 pairing terms across three batched checks (ValidateCT, the consistency check, and the session-key ratio), now $\approx 1{,}075$–$1{,}105$ ms (down from $\approx 4{,}550$ ms) thanks to final-exponentiation batching. TB-IBE remains faster in decryption, but by **$\approx 3.8\times$** (e.g. $1088.44 / 282.52$ at $n=k=10$) rather than the previously reported $6\times$ — both numbers dropped, but BBH's benefited more in relative terms because its checks had more pairing terms to batch (6) than a single TB-IBE decrypt call has to begin with (1, which cannot be batched against anything).

### Discussion: Pure Python vs. Compiled Pairing Libraries
Even after the optimizations in this revision, $T_p \approx 293$ ms is still an artifact of the pure Python `py_ecc` library. In production compiled libraries (such as `RELIC` or `mcl`), pairings execute in **less than 2 ms** (e.g., $\approx 1.5$ ms on commodity hardware) — the remaining gap versus a compiled backend ($\approx 195\times$) is now smaller than before this revision's fixes ($\approx 510\times$ at the original $\approx 765$ ms), since roughly two-thirds of the original per-pairing cost turned out to be avoidable in pure Python too, but the majority of the gap to a compiled library is inherent to interpreting Python bytecode for the underlying field arithmetic, not fixable at this level.

If a compiled library is used on top of this revision's changes:
- TB-IBE decryption time falls from $\approx 283$ ms to **under 2 ms**.
- BBH decryption time falls from $\approx 1.08$ s to **under 10 ms** (6 Miller-loop-equivalent terms × $\approx 1.5$ ms).
- TB-IBE Verified Key Extraction latency for $k=3$ drops to well under $50$ ms (unverified base + $k$ batched checks at compiled-pairing speed), which is highly practical for web deployments.

---

## G. Relationship to Prior Consistency Notions

The concept of decryption consistency in threshold setting is inspired by the "Key Generation Consistency" introduced in Boneh, Boyen, and Halevi [3], where the consistency of keys is checked during decryption using a series of bilinear pairings to prevent malicious server share injections. 

We extend this consistency notion to the **blind threshold setting**, where the authority structure includes both an ICA and $n$ independent KGCs. By introducing public share verifiability directly into the `ObtainKey` protocol — $k$ two-term verification checks, one per share — TB-IBE guarantees consistency *before* the key is finalized, avoiding the necessity of the three-check, six-pairing-term validation BBH instead performs during every single decryption operation. This results in significant computational savings for the decrypting client while preserving robust security guarantees under malicious share injection attacks; Section F quantifies the remaining (now smaller, but still real) per-share verification gap between the two schemes once both benefit from batched final exponentiation.

---

## H. Summary of Implementation Optimizations Applied

This revision of the report reflects four implementation-level changes to the reference code, none of which alter the schemes' security properties or on-wire formats — they change *how* the same algorithms are computed, not *what* is computed:

1. **Batched final exponentiation for single-equation pairing checks.** `verify_partial_key` (TB-IBE), `share_verify` and `validate_ct` (BBH), and BBH `decrypt`'s internal checks now combine all of an equation's Miller loop outputs and apply one shared final exponentiation, instead of one final exponentiation per pairing. Independent equations (e.g. BBH `decrypt`'s ValidateCT vs. its consistency check) are deliberately kept as separate final exponentiations, since fusing unrelated equations without random combiners would let crafted inputs cancel out and defeat both checks at once.
2. **Fixed `pairing_check()` to use `py_ecc`'s optimized final exponentiation.** `py_ecc` exposes both a naive full-exponent path (used internally when `miller_loop(..., final_exponentiate=True)`) and a faster easy-part/hard-part decomposition (`final_exponentiate()`). The reference `pairing_check()` had been using the former; routing it through the latter is a $\approx 2.7\times$ speedup on every remaining single-pairing call (TB-IBE/Emura Encrypt/Decrypt, BBH Setup) for a bit-identical result.
3. **Verification-key caching across users.** TB-IBE's DKG setup now precomputes each party's $v_i$ (G2) and $w_i$ (G1) once, up front, instead of leaving every user's key verification/reconstruction to re-derive them from the public polynomial commitments via $O(k)$ group operations each. This trades a one-time $O(n)$ Setup cost for $O(1)$-per-party lookups on every subsequent key request (Section F, point 3).
4. **Elimination of redundant recomputation in BBH.** `temp = g_{1,\alpha}^{H(ID)} \cdot h_1$ depends only on the identity and public parameters, not on the server index, so it is now computed once and threaded through `share_key_gen`/`share_verify`/`encrypt`/`validate_ct`/`decrypt` instead of being re-derived independently by each. `decrypt()` also accepts an optional `skip_validation` flag so a caller that already ran `validate_ct()` on a ciphertext is not charged for it a second time.

All reported numbers in this document were regenerated from `tests/run_benchmark.py` after these changes, and the full test suite (including the adversarial `test_bbh_malicious_share` and `test_consistency.py` cases, which specifically target the security properties these changes touch) passes unchanged.

---

## References

[1] M. Green and S. Hohenberger, "Blind Identity-Based Encryption and Simulatable Oblivious Transfer," in *ASIACRYPT*, 2007.

[2] K. Emura, A. Miyaji, and M. S. Rahman, "Identity-Based Encryption with Security Against the KGC: A Formal Model and Its Instantiation from Lattices," *Theoretical Computer Science*, vol. 935, pp. 84–112, 2022.

[3] D. Boneh, X. Boyen, and S. Halevi, "Chosen Ciphertext Secure Public Key Threshold Encryption Without Random Oracles," in *CT-RSA 2006*, LNCS 3860, pp. 226–243, Springer, 2006.
