# TB-IBE 實作前置分析摘要

> 給 GitHub Copilot 的背景文件。本文件整理自論文《Threshold Blind Identity-Based Encryption with Identity Authentication》的實作規劃討論，尚未開始寫程式，先確認架構與待釐清事項。

---

## 1. 系統角色與資料流

三個角色：
- **Data User**：向多個 KGC 送出盲化請求、收集門檻數量的部分金鑰、本地重建私鑰
- **ICA（半誠實）**：驗證使用者真實身分，發出盲化憑證 `(u_i, σ_i)` 與陷門值 `td_i`
- **KGC 群（共 n 個，門檻 k）**：透過 Shamir 分享隱含持有主金鑰 `MSK = f(0)`，任一 KGC 只持有分享值 `SK_i = f(i)`

### 演算法流程（8 步）

| 步驟 | 演算法 | 說明 |
|---|---|---|
| 1 | `Setup(λ) → PP` | 產生雙線性群參數 `(G, H)` |
| 2 | `ICA.Setup(PP) → (ik_ICA, vk_ICA)` | ICA 簽章金鑰對 |
| 3 | `KGC.Setup(PP,n,k) → (Y, VK_KGC, {SK_i})` | DKG 建立門檻環境，`Y = g^MSK` |
| 4 | `ICA.Cert(ID,I,ik_ICA) → (Γ,TD)` | 對每個 `i∈I`：`u_i = H(ID)·g^{td_i}`，簽章 `σ_i` |
| 5 | `ObtainKey/IssueKey`（互動協定） | User 送 `(u_i,σ_i)` 給 KGC_i，驗證後回傳 `μ_i = u_i^{SK_i}` |
| 6 | User 端重建 | 驗證 `e(μ_i,g)=e(u_i,v_i)`；`\|S\|≥k` 時用 Lagrange 係數重建 `sk_ID = H(ID)^{MSK}` |
| 7 | `Encrypt(Y,ID,M) → C` | `C=(g^r, M·e(H(ID),Y)^r)` |
| 8 | `Decrypt(sk_ID,C) → M` | `M = C_2 / e(sk_ID,C_1)` |

---

## 2. 待釐清事項（開始寫程式前需要決定）

這些是會實際卡住實作的地方，不是論文證明層級的問題：

1. **DKG 協定完全未指定** — 論文只說 KGC 們「互動執行安全的 DKG」，沒有給出具體建構（無 commitment、無 dispute 階段）。
   → 建議先用 **trusted-dealer 模擬**（dealer 產生 `f(z)` 並分發 shares）作為第一版，之後再替換成真正的 DKG（如 Feldman VSS / Pedersen DKG / GJKR）。
2. **簽章方案 `Π_Sig` 未指定** — 只要求 EUF-CMA 安全，具體方案自由選擇。 
   → 建議預設 Ed25519，做成可替換模組。
3. **Hash-to-group `H` 的具體實作未指定** — 需要行為接近 random oracle，不能用「hash 後亂乘」這種不安全的簡化做法。
   → 建議用符合 RFC 9380 的 hash-to-curve。
4. **論文寫的是對稱配對 `e: G×G→G_T`（Type-1），但代數結構其實不需要對稱** — 檢查所有配對呼叫（`e(μ_i,g)=e(u_i,v_i)`、`e(sk_ID,C_1)`、`e(H(ID),Y)`），發現元素可以乾淨地分成兩族：
   - 「hash/key 族」：`H(ID)`, `u_i`, `μ_i`, `sk_ID` → 放 `G_1`
   - 「generator 族」：`g`, `v_i`, `Y`, `C_1=g^r` → 放 `G_2`

   每次配對呼叫都恰好各取一族一個元素，代表可以改用效能好很多的 **Type-3 非對稱配對**（如 BLS12-381），而不必用效能差、且函式庫已停止維護的 Type-1 曲線函式庫（如 PBC）。
   → 需確認論文後續沒有規劃「兩個 hash 輸出互相配對」這種用法，否則此優化不成立。
5. **`ICA.Cert` 中的索引集合 `I` 與 `n,k` 的關係未說明** — 推測 `I ⊆ {1,...,n}` 且 `|I| ≥ k`（讓部分 KGC 拒答後仍可重建），但需確認 `I` 是使用者自選還是系統固定。

> 另外備註（不影響實作，但寫程式時會照論文定義走）：Definition 3 的 Challenge 限制寫「for any honest index i∈S」，但 S 定義為**已腐化**集合，語意上應該是 `i∉S`。

---

## 3. 推薦技術棧

| 項目 | 選擇 | 理由 |
|---|---|---|
| 語言 | **Python** | 研究原型優先可讀性、可重現性、快速疊代；門檻規模小，效能非瓶頸 |
| 配對函式庫 | **py_ecc**（BLS12-381, Type-3） | 純 Python、維護中（Ethereum Foundation）、原生支援 G1/G2/GT + pairing()，與上述 Type-3 拆分正好對應 |
| 備選（效能提升時） | mcl Python bindings | 之後若效能吃緊，只需替換 `pairing/` 模組，架構不變 |

**避免使用 Charm-Crypto / PBC**：兩者皆已停止維護、僅支援對稱曲線、安裝困難（依賴舊版 OpenSSL / GMP）。

---

## 4. 專案架構

```
tbibe/
├── pairing/          # 封裝 py_ecc：G1/G2/GT 運算、pairing()、hash_to_group()
├── primitives/        # 簽章方案、Shamir / Lagrange 係數計算
├── entities/           # ICA、KGC、User 物件，持有狀態並呼叫演算法
├── protocols/           # Setup / ICA.Setup / KGC.Setup(DKG) / ICA.Cert / ObtainKey-IssueKey
├── scheme/               # Encrypt / Decrypt，頂層組裝
├── serialization/         # 群元素、PP、密文的編解碼
├── config.py               # 曲線選擇、安全參數、n/k 預設值
└── tests/
    ├── test_pairing.py
    ├── test_lagrange.py
    ├── test_protocol.py       # 完整 ObtainKey/IssueKey 流程，不同 S
    ├── test_encrypt_decrypt.py
    └── test_consistency.py    # Theorem 4：惡意 KGC 注入偽造 share
```

分工原則：`pairing/` 不外洩 py_ecc 型別；`entities/` 不直接做群運算（委派給 primitives/protocols）；`scheme/` 是唯一組裝論文頂層演算法的模組。

---

## 5. 核心資料結構

- `PublicParams`：`(curve_id, hash_fn)`
- `KGCSetupResult`：`Y: G2Point`，`VK_KGC: List[G2Point]`，`shares: Dict[int, Fr]`（測試/dealer 視角，實際部署每個 KGC 只持有自己那份）
- `Certificate`：`u_i, sigma_i, td_i` 合併成一個 dataclass（三者總是一起產生/消費）
- `PartialKey`：`mu_i: G1Point`, `kgc_index: int`
- `Ciphertext`：`C1: G2Point`, `C2: GTPoint`
- `SecretKey`：`sk_ID: G1Point`

群元素以 py_ecc 原生 tuple 的薄包裝表示，序列化（壓縮點編碼）集中在單一模組處理。

---

## 6. 開發里程碑（每個都可獨立測試）

1. 配對後端 + hash-to-group，用已知 BLS12-381 測試向量驗證
2. `Setup` / `ICA.Setup`（簡單）
3. `KGC.Setup`：先用 trusted-dealer 版 Shamir sharing 解鎖後續開發，DKG 待確認後補上
4. `ICA.Cert` + 簽章封裝
5. `ObtainKey`/`IssueKey` 單輪、單一 KGC
6. 多 KGC 回應的門檻重建（Lagrange in exponent），含 `|S|<k` 拒絕邏輯
7. `Encrypt`/`Decrypt`
8. 端到端正確性測試，完全比照論文的 correctness 推導
9. Theorem 4 對抗性測試：注入偽造 `μ_i'`，確認驗證機制永遠拒絕（不會悄悄產生錯誤金鑰）
10. 不同 `(n,k)` 下的效能測試

---

## 7. 測試策略重點

- **配對基本性質**：`e(g,g)≠1`；雙線性 `e(g^a,g^b)=e(g,g)^{ab}`
- **Lagrange 係數**：任意 k 子集重建出相同的 `f(0)`
- **完整協定往返**：隨機 `(n,k,ID,M)` 跑完整流程，確認還原出的 `M` 正確
- **驗證健全性**：篡改一個惡意 KGC 的 `μ_i`，確認一定被 `e(μ_i,g)=e(u_i,v_i)` 拒絕（對應論文 Lemma 1 / Theorem 4）
- **門檻邊界**：`|S|=k-1` 必須輸出 `⊥`；`|S|=k` 必須成功；`|S|=n` 任取子集結果一致
- **無效輸入**：偽造簽章 → KGC 回 `⊥`；格式錯誤的群元素 → 序列化層拒絕
- **跨 KGC 一致性**：同一 `ID` 用兩個不同的有效 k 子集重建，`sk_ID` 必須相同

---

## 8. 需要你先決定的三件事（開始寫程式前）

1. `KGC.Setup` 先用 trusted-dealer 模擬可以嗎？還是一開始就要實作特定 DKG 協定？
2. `Π_Sig` 簽章方案有偏好嗎（預設 Ed25519）？還是刻意保留為可替換模組？
3. 確認 Type-1 → Type-3 的重新映射（hash/key 族放 G1、generator 族放 G2）沒問題，也就是論文後續沒有規劃「兩個 hash 輸出互相配對」的用法。
