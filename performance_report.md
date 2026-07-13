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
| **Public Share Verifiability** | N/A | N/A | Yes ($3 \cdot T_p$ per share) | Yes ($2 \cdot T_p$ per share) |
| **Decryption Correctness** | Yes | Yes | Yes | Yes |
| **Decryption Consistency (Theorem 4)** | N/A | N/A | Yes (Unconditional, via re-verification) | Yes (Unconditional, via share verifiability) |
| **Security Model** | IND-ANON-CPA | IND-ANON-CPA / KGC / ICA | IND-ANON-CPA | IND-ANON-CPA / KGC / ICA |
| **Hard Assumption** | DBDH | DBDH | DBDH | DBDH |

---

## B. Theoretical Complexity Analysis

Table 2 compares the theoretical computational complexity of Setup, Key Extraction (or ObtainKey), Encryption, and Decryption. Let $T_{e,1}$, $T_{e,2}$, and $T_{e,T}$ denote the scalar multiplication/exponentiation times in $\mathbb{G}_1$, $\mathbb{G}_2$, and $\mathbb{G}_T$, respectively. Let $T_p$ represent the pairing computation time, $T_h$ the hash-to-curve time, $T_{s,1}$, $T_{s,2}$ the group additions in $\mathbb{G}_1$ and $\mathbb{G}_2$, $T_m$ modular multiplications in $\mathbb{Z}_p$, and $T_{inv}$ the modular inversion time. $T_{sign}$ and $T_{verify}$ denote the signature operations. $\mathbb{G}_T$ multiplication/division ($T_g$) is omitted from the table as its cost ($< 0.1$ ms) is negligible relative to all other primitives.

For our scheme and BBH, $n$ is the total number of KGCs/servers and $k$ is the threshold. In TB-IBE and BBH, we analyze the key extraction cost under two settings:
1. **Unverified Mode**: The user skips the share verification step and directly reconstructs the key in the exponent. While faster, this mode lacks resilience to malicious authority attacks and does not satisfy consistency.
2. **Verified Mode (Standard)**: The user verifies all $k$ shares before reconstruction to enforce decryption consistency and prevent malicious share injection. This adds $2k \cdot T_p$ pairing overhead for TB-IBE and $3k \cdot T_p$ pairing overhead for BBH.

### Table 2: Theoretical Computational Complexity
| Scheme | Setup | Key Extraction / ObtainKey | Encryption | Decryption |
| :--- | :--- | :--- | :--- | :--- |
| **GH-07** | $1 \cdot T_{e,1}$ | $2 \cdot T_{e,1}$ | $2 \cdot T_{e,1} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $2 \cdot T_p$ |
| **E-17** | $1 \cdot T_{e,2} + T_{sig.kg}$ | $2 \cdot T_{e,1} + 1 \cdot T_{s,1} + T_{sign} + T_{verify}$ | $2 \cdot T_{e,1} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $2 \cdot T_p$ |
| **E-17 (Asymmetric)** | $1 \cdot T_{e,2} + 1 \cdot T_{e,1} + T_{sig.kg}$ | $3 \cdot T_{e,1} + 2 \cdot T_{s,1} + T_{sign} + T_{verify}$ | $1 \cdot T_h + 1 \cdot T_{e,2} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $1 \cdot T_p$ |
| **BBH** | $(2n+1)T_{e,1} + n T_{e,2} + T_p$† | **Unverified**: $3k \cdot T_{e,1} + 2k \cdot T_{e,2} + (3k-1)T_{s,1} + (k-1)T_{s,2}$ <br> **Verified**: $\text{Unverified} + 3k \cdot T_p$ | $T_{e,T} + T_{e,2} + 2 \cdot T_{e,1} + T_{s,1}$‡ | $6 \cdot T_p$§ |
| **TB-IBE** | $k(T_{e,1} + T_{e,2}) + T_{sig.kg}$ | **Unverified**: $3k \cdot T_{e,1} + (2k-2)T_{s,1} + k \cdot T_{inv}$ <br> **Verified**: $\text{Unverified} + 2k \cdot T_p$ | $1 \cdot T_h + 1 \cdot T_{e,2} + 1 \cdot T_p + 1 \cdot T_{e,T}$ | $1 \cdot T_p$ |

†BBH Setup includes a one-time precomputation of $e(g_{1,\alpha}, g_{2,\text{base}})$ which is cached and reused by Encrypt and Decrypt.

‡BBH Encrypt assumes the pairing constant $e(g_{1,\alpha}, g_{2,\text{base}})$ has been precomputed during Setup and cached. The $T_{e,T}$ accounts for the GT exponentiation $\text{pairing\_const}^s$, and $T_{e,2}$ accounts for computing $B = g_{2,\text{base}}^s \in \mathbb{G}_2$.

§BBH Decrypt performs 6 pairings total: 2 for ValidateCT, 2 for the consistency check, and 2 for the final session key reconstruction. The negligible GT multiplication/division operations ($< 0.1$ ms each) are omitted from this formula.

TB-IBE and the asymmetric Emura scheme achieve identical decryption complexity ($1 \cdot T_p$), while BBH requires a significantly higher decryption computational complexity of $6 \cdot T_p$ due to the inclusion of ciphertext validation, consistency checks, and reconstruction verification during each decryption operation.

*Note: Table 2 lists the dominant cryptographic operations for each phase. The accuracy of the formula-derived predictions varies by scheme and phase:*

- *For **Emura** (all phases) and **BBH Encrypt/Decrypt**, the formula predictions match measured values within **3–9%**, confirming that the dominant primitives account for nearly all execution time.*
- *For **TB-IBE Setup**, predictions fall within **5–8%** of measured values across all $(n, k)$ configurations.*
- *For **TB-IBE Extract (unverified)**, the formula over-predicts by **14–17%** at small thresholds ($k = 2, 3, 5$), narrowing to approximately **3%** at $k = 10$. This systematic negative gap arises because the formula counts $k$ full base-point scalar multiplications ($T_{e,1}$), while the implementation performs the first multiplication against the cached base point at a lower marginal cost; the gap shrinks as $k$ grows and the per-share amortization dominates.*
- *For **BBH Extract (unverified)**, the formula substantially over-predicts (by roughly $2\times$ at $k = 2$), because the implementation exploits point-accumulation shortcuts during Lagrange combination that are not reflected in the asymptotic term count. The formula should therefore be interpreted as a conservative upper bound for BBH extraction cost.*

*These discrepancies are implementation-specific and do not affect the relative complexity comparisons between schemes.*

---

## C. Primitive Micro-benchmarks

To evaluate the concrete execution time, we benchmarked the cryptographic primitives using the `py_ecc` Python library on the target commodity CPU. The results, averaged over 500 iterations for fast operations and 50 iterations for slow operations, are presented in Table 3.

### Table 3: Micro-benchmark Results for Cryptographic Primitives (BLS12-381)
| Operation | Symbol | Average Time (ms) | Description |
| :--- | :---: | :---: | :--- |
| **G1 Base Scalar Multiplication** | $T_{e,1}$ | 13.75 ms | Scalar multiplication in $\mathbb{G}_1$ |
| **G2 Base Scalar Multiplication** | $T_{e,2}$ | 59.48 ms | Scalar multiplication in $\mathbb{G}_2$ |
| **GT Exponentiation** | $T_{e,T}$ | 40.49 ms | Exponentiation in target group $\mathbb{G}_T$ |
| **Bilinear Pairing** | $T_p$ | 765.43 ms | Pairing computation $e(P, Q)$ |
| **Hash-to-G1** | $T_h$ | 2.95 ms | Hashing identity string into $\mathbb{G}_1$ |
| **G1 Addition** | $T_{s,1}$ | 0.03 ms | Point addition in $\mathbb{G}_1$ |
| **G2 Addition** | $T_{s,2}$ | 0.15 ms | Point addition in $\mathbb{G}_2$ |
| **Modular Inverse** | $T_{inv}$ | 0.20 ms | Modular inversion in scalar field $\mathbb{Z}_p$ |
| **Modular Multiplication** | $T_m$ | < 0.01 ms | Modular multiplication in $\mathbb{Z}_p$ |
| **Ed25519 Signing** | $T_{sign}$ | 0.07 ms | Ed25519 signature generation |
| **Ed25519 Verification** | $T_{verify}$ | 0.20 ms | Ed25519 signature verification |
| **Ed25519 Keygen** | $T_{sig.kg}$ | 0.08 ms | Ed25519 key generation |

*Note: $\mathbb{G}_T$ multiplication and division operations were measured at $< 0.1$ ms and are omitted from the table and from Table 2 formulas as they are negligible relative to all other operations.*

*Note: The micro-benchmark $T_p$ is measured in isolated, single-call conditions (cold state). In a warm execution context (e.g., within a full protocol run where caches and JIT-compiled paths are active), the effective pairing time may be slightly lower. This explains why some Table 5 measurements involving a single pairing (e.g., TB-IBE Decrypt) may appear marginally below the Table 3 $T_p$ value.*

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
- **TB-IBE Verified Extraction** values are computed as $\text{Unverified (measured)} + 2k \cdot T_p$ (micro-benchmark mean), not independently measured. This is because our implementation's share verification calls the same pairing primitive benchmarked in Table 3. The formula-derived column is provided for theoretical cross-validation; the unverified column and all other columns are independently measured.
- **Emura Cert** cost scales with $n$ because, for fair comparison, our benchmark generates $n$ independent blind tokens (one per target KGC) even though Emura's original single-KGC architecture would only require one. This simulates the workload an Emura-based system would incur if extended to interact with $n$ authorities.
- **Emura Extract (verified) = Extract (unverified)** because the Emura scheme has no share verification mechanism (Table 1 marks Public Share Verifiability as N/A). Both columns are shown for tabular consistency.

### Table 5: Protocol Phase Execution Times (in milliseconds)
| Scheme | $n$ | $k$ | Setup (ms) | Cert (ms) | Extract (unverified) (ms) | Extract (verified) (ms) | Encrypt (ms) | Decrypt (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **TB-IBE** | 3 | 2 | 150.21 ms | 48.20 ms | 71.22 ms | 3,132.93 ms† | 861.43 ms | 750.63 ms |
| **BBH** | 3 | 2 | 998.98 ms | N/A | 249.08 ms | 4,818.23 ms | 127.55 ms | 4,546.62 ms |
| **Emura** | 3 | 2 | 72.66 ms | 51.81 ms‡ | 29.71 ms | 29.71 ms¶ | 873.31 ms | 763.78 ms |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 3 | 3 | 232.77 ms | 47.29 ms | 103.78 ms | 4,696.34 ms† | 929.75 ms | 750.55 ms |
| **BBH** | 3 | 3 | 1,001.14 ms | N/A | 346.79 ms | 7,141.32 ms | 134.31 ms | 4,552.42 ms |
| **Emura** | 3 | 3 | 72.81 ms | 52.91 ms‡ | 28.21 ms | 28.21 ms¶ | 853.82 ms | 746.20 ms |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 5 | 3 | 222.99 ms | 74.26 ms | 100.53 ms | 4,693.10 ms† | 855.89 ms | 749.73 ms |
| **BBH** | 5 | 3 | 1,146.17 ms | N/A | 344.88 ms | 7,160.99 ms | 127.00 ms | 4,521.60 ms |
| **Emura** | 5 | 3 | 72.09 ms | 86.19 ms‡ | 27.51 ms | 27.51 ms¶ | 902.16 ms | 814.83 ms |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 5 | 5 | 364.28 ms | 74.34 ms | 177.94 ms | 7,832.22 ms† | 861.12 ms | 744.25 ms |
| **BBH** | 5 | 5 | 1,165.13 ms | N/A | 622.84 ms | 11,974.48 ms | 127.62 ms | 4,593.53 ms |
| **Emura** | 5 | 5 | 76.34 ms | 87.69 ms‡ | 29.45 ms | 29.45 ms¶ | 859.58 ms | 755.51 ms |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 7 | 4 | 284.50 ms | 103.98 ms | 144.58 ms | 6,268.01 ms† | 855.27 ms | 747.75 ms |
| **BBH** | 7 | 4 | 1,317.36 ms | N/A | 509.57 ms | 9,652.78 ms | 126.72 ms | 4,593.80 ms |
| **Emura** | 7 | 4 | 73.73 ms | 122.46 ms‡ | 28.39 ms | 28.39 ms¶ | 847.81 ms | 753.89 ms |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 7 | 7 | 520.98 ms | 103.79 ms | 258.49 ms | 10,974.48 ms† | 864.98 ms | 759.86 ms |
| **BBH** | 7 | 7 | 1,287.05 ms | N/A | 850.22 ms | 16,820.50 ms | 124.32 ms | 4,599.03 ms |
| **Emura** | 7 | 7 | 74.01 ms | 119.80 ms‡ | 27.60 ms | 27.60 ms¶ | 843.20 ms | 750.06 ms |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 10 | 5 | 364.92 ms | 145.17 ms | 174.62 ms | 7,828.90 ms† | 856.87 ms | 755.39 ms |
| **BBH** | 10 | 5 | 1,510.36 ms | N/A | 604.48 ms | 11,957.77 ms | 126.48 ms | 4,535.89 ms |
| **Emura** | 10 | 5 | 73.09 ms | 173.35 ms‡ | 28.80 ms | 28.80 ms¶ | 865.43 ms | 750.38 ms |
|---------------------------------------------------------------------------------------------------------------------|
| **TB-IBE** | 10 | 10 | 729.33 ms | 146.97 ms | 401.73 ms | 15,710.29 ms† | 850.25 ms | 749.30 ms |
| **BBH** | 10 | 10 | 1,512.90 ms | N/A | 1,299.92 ms | 24,036.94 ms | 123.39 ms | 4,543.29 ms |
| **Emura** | 10 | 10 | 73.02 ms | 176.08 ms‡ | 27.77 ms | 27.77 ms¶ | 851.62 ms | 759.25 ms |

†Computed as Unverified (measured) + $2k \cdot T_p$ (micro-benchmark mean), not independently measured.
‡Emura Cert cost scales with $n$ because the benchmark generates $n$ blind tokens for fair comparison; Emura's original single-KGC architecture requires only one.
¶Emura has no share verification mechanism; verified = unverified.

---

## F. Observations and Discussion

1. **Setup Phase Cost**: 
   - TB-IBE uses a DKG setup phase that scales linearly with $k$, taking approximately $72.9 \cdot k$ ms.
   - BBH uses a trusted-dealer setup that is computationally heavier: the cost includes $(2n+1)$ $\mathbb{G}_1$ scalar multiplications, $n$ $\mathbb{G}_2$ scalar multiplications, and one pairing precomputation $e(g_{1,\alpha}, g_{2,\text{base}})$ which is cached for later use by Encrypt and Decrypt. The measured cost fits $\approx 73 \cdot n + 787$ ms (empirically fitted model); the ~787 ms intercept closely matches $T_p$ (the precomputed pairing). Note that the theoretical formula in Table 2 predicts a steeper per-$n$ slope of $(2T_{e,1} + T_{e,2}) \approx 87$ ms/server, consistent with the systematic over-prediction discussed in the Table 2 footnote.
   - Emura has a constant setup cost ($\approx 73$ ms) representing a single KGC initialization.
2. **Certification Phase Cost**:
   - TB-IBE and Emura require generating certificates. For TB-IBE, $n$ certificates are generated (one per KGC). For Emura, the original scheme requires only one certificate for its single KGC; however, our benchmark generates $n$ certificates for fair workload comparison, resulting in costs that scale linearly with $n$ ($\approx 17.3 \cdot n$ ms, derived from Table 5 measurements: 51.8/3 $\approx$ 86.2/5 $\approx$ 122.5/7 $\approx$ 173.4/10 $\approx$ 17.3 ms/KGC).
   - BBH does not require an ICA certification phase, as it is a standard (non-blind) threshold IBE scheme.
3. **Key Extraction & Reconstruction (ObtainKey)**:
   - **Without Verification (Unverified Mode)**: Reconstruction is highly efficient in TB-IBE and Emura, as it is done with fast scalar operations. BBH requires $k$ server share evaluations and Lagrange combines, which take longer due to multiple G1 and G2 scalar multiplications per share.
   - **With Verification (Verified Mode - Standard)**: BBH requires $3k$ pairing operations to verify shares ($3 \cdot T_p$ per share for the 3-equation pairing check). TB-IBE requires $2k$ pairings ($2 \cdot T_p$ per share), yielding a **33% verification cost reduction** over BBH per share.
4. **Encryption and Decryption Efficiency**:
   - **Encryption**: Encryption takes $\approx 860$–$930$ ms in TB-IBE and Emura, dominated by one online pairing computation. BBH Encrypt is faster ($\approx 127$ ms) because its pairing constant is precomputed during Setup and cached; Encrypt requires $T_{e,T}$ (GT exponentiation of the cached constant), one $\mathbb{G}_2$ scalar multiplication ($B = g_{2}^s$), and two $\mathbb{G}_1$ scalar multiplications, avoiding any online pairing. The formula prediction of $T_{e,T} + T_{e,2} + 2T_{e,1} + T_{s,1} = 127.50$ ms closely matches the measured $\approx 127$ ms average across all configurations.
   - **Decryption**: TB-IBE and Emura decryption require a single pairing operation ($\approx 750$ ms). In contrast, BBH Decrypt performs 6 pairings total (2 for ValidateCT, 2 for the consistency check, 2 for the session key reconstruction), taking $\approx 4,550$ ms. This makes TB-IBE **over 6 times faster** in decryption than BBH.

### Discussion: Pure Python vs. Compiled Pairing Libraries
The bilinear pairing latency of $T_p \approx 765.43$ ms is an artifact of the pure Python `py_ecc` library. In production compiled libraries (such as `RELIC` or `mcl`), pairings execute in **less than 2 ms** (e.g., $\approx 1.5$ ms on commodity hardware). 

If a compiled library is used:
- TB-IBE decryption time falls from $750$ ms to **under 2 ms**.
- BBH decryption time falls from $4.5$ seconds to **under 10 ms** (6 pairings × 1.5 ms).
- TB-IBE Verified Key Extraction latency for $k=3$ drops to $\approx 110$ ms (unverified base + $6 \times 1.5$ ms), which is highly practical for web deployments.

---

## G. Relationship to Prior Consistency Notions

The concept of decryption consistency in threshold setting is inspired by the "Key Generation Consistency" introduced in Boneh, Boyen, and Halevi [3], where the consistency of keys is checked during decryption using a series of bilinear pairings to prevent malicious server share injections. 

We extend this consistency notion to the **blind threshold setting**, where the authority structure includes both an ICA and $n$ independent KGCs. By introducing public share verifiability directly into the `ObtainKey` protocol using $2k$ pairings, TB-IBE guarantees consistency *before* the key is finalized, avoiding the necessity of performing $6$ pairings during every single decryption operation. This results in significant computational savings for the decrypting client while preserving robust security guarantees under malicious share injection attacks.

---

## References

[1] M. Green and S. Hohenberger, "Blind Identity-Based Encryption and Simulatable Oblivious Transfer," in *ASIACRYPT*, 2007.

[2] K. Emura, A. Miyaji, and M. S. Rahman, "Identity-Based Encryption with Security Against the KGC: A Formal Model and Its Instantiation from Lattices," *Theoretical Computer Science*, vol. 935, pp. 84–112, 2022.

[3] D. Boneh, X. Boyen, and S. Halevi, "Chosen Ciphertext Secure Public Key Threshold Encryption Without Random Oracles," in *CT-RSA 2006*, LNCS 3860, pp. 226–243, Springer, 2006.
