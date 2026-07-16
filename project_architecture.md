# TB-IBE 專案架構說明

## 專案總覽

本專案實作了 **Threshold Blind Identity-Based Encryption (TB-IBE)** 方案，以及兩個對照方案（Emura et al. 與 BBH Threshold IBE），並在 BLS12-381 曲線上進行效能對照實驗。

---

## 目錄結構

```
ESORICS 2019/
├── tbibe/                              ← 主套件（Python package）
│   ├── pairing/                        ← 底層密碼學引擎
│   │   ├── backend.py                  ← BLS12-381 曲線操作封裝（py_ecc）
│   │   ├── codec.py                    ← 橢圓曲線元素序列化/反序列化
│   │   └── hash_to_group.py            ← Hash-to-G1 映射函式
│   │
│   ├── primitives/                     ← 基礎密碼學元件
│   │   ├── shamir.py                   ← Shamir 秘密分享 & Lagrange 插值
│   │   └── signatures.py              ← Ed25519 簽章（ICA 憑證用）
│   │
│   ├── protocols/                      ← TB-IBE 專屬協議
│   │   ├── setup.py                    ← 公共參數初始化
│   │   ├── dkg.py                      ← 分散式金鑰生成（DKG）
│   │   ├── certificate.py              ← ICA 憑證發行（ICA.Cert）
│   │   └── key_issue.py                ← KGC 金鑰簽發 + 使用者端重構（ObtainKey）
│   │
│   ├── scheme/                         ← 三個方案的加解密核心
│   │   ├── ibe.py                      ← TB-IBE（本論文方案）
│   │   ├── emura.py                    ← Emura et al.（對照組）
│   │   └── bbh.py                      ← BBH Threshold IBE（對照組）
│   │
│   ├── entities/                       ← 實體角色封裝
│   │   └── wrapper.py                  ← User / ICA / KGC 類別的高階 API
│   │
│   ├── config.py                       ← 全域設定
│   └── types.py                        ← 型別定義
│
├── tests/                              ← 測試與效能量測
│   ├── test_protocol.py                ← TB-IBE 完整協議測試
│   ├── test_encrypt_decrypt.py         ← TB-IBE 加解密正確性
│   ├── test_consistency.py             ← TB-IBE 惡意 KGC 防禦（Theorem 4）
│   ├── test_lagrange.py                ← Shamir / Lagrange 單元測試
│   ├── test_pairing.py                 ← 底層配對運算測試
│   ├── test_emura.py                   ← Emura 方案測試
│   ├── test_bbh.py                     ← BBH 方案測試
│   └── run_benchmark.py                ← 效能 benchmark 腳本
│
├── performance_report.md               ← 效能分析報告（Section VI）
├── benchmark_results.json              ← 原始 benchmark 數據
├── TB-IBE_Implementation_Spec_v3.md    ← 實作規格書
└── pyproject.toml / requirements.txt   ← 套件設定與依賴
```

---

## 各層職責說明

### 1. 底層引擎 — `tbibe/pairing/`

所有三個方案共用的密碼學基礎設施。

| 檔案 | 職責 |
|:---|:---|
| `backend.py` | 封裝 `py_ecc` 的 BLS12-381 曲線操作：G1/G2/GT 的純量乘法、加法、配對運算（pairing）、隨機數生成等。對上層提供統一介面。 |
| `codec.py` | 橢圓曲線點的壓縮/解壓縮序列化，用於計算密文與金鑰的位元組長度。 |
| `hash_to_group.py` | 將身份字串（Identity string）雜湊映射到 G1 群元素，實作 `hash_identity_to_g1(ID)`。 |

### 2. 基礎元件 — `tbibe/primitives/`

| 檔案 | 職責 | 被哪些方案使用 |
|:---|:---|:---|
| `shamir.py` | Shamir 秘密分享的多項式取樣、求值、Lagrange 插值係數計算 | TB-IBE、BBH |
| `signatures.py` | Ed25519 簽章的金鑰產生、簽署、驗證（用於 ICA 憑證） | TB-IBE、Emura |

### 3. TB-IBE 協議 — `tbibe/protocols/`

> **此目錄專屬 TB-IBE 方案**，Emura 和 BBH 不使用。

| 檔案 | 對應協議階段 | 說明 |
|:---|:---|:---|
| `setup.py` | **System Setup** | 初始化公共參數（生成器、主公鑰等） |
| `dkg.py` | **Distributed Key Generation** | 模擬 n 個 KGC 的分散式金鑰生成，產生各 KGC 的秘密份額；trusted-dealer 版本額外一次性預算好每個 KGC 的驗證金鑰 $v_i \in \mathbb{G}_2$、$w_i \in \mathbb{G}_1$（`verification_keys_by_index`/`verification_keys_g1_by_index`），避免每個使用者的金鑰驗證/重構都重新用公開承諾算一次 |
| `certificate.py` | **ICA.Cert** | ICA 對使用者產生盲化憑證（blind certificate），使用 Ed25519 簽章 |
| `key_issue.py` | **IssueKey + ObtainKey** | KGC 簽發局部金鑰份額、使用者端份額驗證（k 次驗證等式，每次 2 個 pairing 項批次成 1 次 final exponentiation）與 Lagrange 重構；驗證用的 $v_i$/$w_i$ 若由 DKG 一次性預先算好（見 `dkg.py`），則直接查表而非每次重算 |

### 4. 加解密核心 — `tbibe/scheme/`

三個方案的加解密演算法都在這個目錄中。

#### TB-IBE — `ibe.py`（本論文方案）

| 函式 | 說明 |
|:---|:---|
| `encrypt(mpk, ID, M)` | 加密：$e(H(ID), Y)^s$ 產生 session key，密文 = $(c_0, c_1) \in \mathbb{G}_2 \times \mathbb{G}_T$ |
| `decrypt(sk_ID, ct)` | 解密：只需 **1 次 pairing** $e(sk_{ID}, c_0)$ 即可還原 session key（底層 `pairing_check` 已改用 py_ecc 較快的 final exponentiation 實作，見下方 BBH 註記） |

> TB-IBE 的金鑰生命週期（setup → DKG → cert → key_issue）由 `protocols/` 負責，`ibe.py` 只處理最終的加解密。

#### Emura et al. — `emura.py`（對照組，完整自包含）

| 函式 | 說明 |
|:---|:---|
| `setup()` | 產生主公鑰 $(Y, Y')$，其中 $Y' = g_1^x$ 是為了 Type-3 非對稱曲線而額外引入的雙重公鑰 |
| `ica_cert(ica_sk, ID)` | ICA 對使用者身份簽發 Ed25519 憑證 |
| `issue_key(msk, ID, cert)` | KGC 驗證憑證後簽發盲化金鑰片段 |
| `obtain_key(y1, y2, mpk)` | 使用者端去盲化重構最終私鑰 $sk_{ID} \in \mathbb{G}_1$ |
| `encrypt(mpk, ID, M)` | 加密（需 1 次 pairing） |
| `decrypt(sk_ID, ct)` | 解密（需 1 次 pairing） |

> **設計重點**：原始 Emura 論文是在對稱配對（Type-1）下設計的。轉換到非對稱配對（Type-3, BLS12-381）時，`ObtainKey` 中的 $e(trapdoor, Y)$ 會遇到群不匹配問題（trapdoor ∈ G1, Y ∈ G2，但 G1 × G2 才能做 pairing）。解法是引入 $Y' = g_1^x \in \mathbb{G}_1$，讓 trapdoor 與 $Y'$ 在同一群中做純量運算。

#### BBH Threshold IBE — `bbh.py`（對照組，完整自包含）

| 函式 | 說明 |
|:---|:---|
| `setup(n, k)` | Trusted-dealer 產生主金鑰 $\alpha$、驗證金鑰向量 $(v_1, ..., v_n) \in \mathbb{G}_1^n$、秘密份額 $SK_i \in \mathbb{G}_2$，並預計算 $e(g_{1,\alpha}, g_2)$（快取為 `pairing_const`，同時快取尚未做 final exponentiation 的 `pairing_const_raw` 供 `decrypt` 批次運算重用） |
| `compute_temp(ID, PK)` | 計算 $temp = g_{1,\alpha}^{H(ID)} \cdot h_1$，只跟 (ID, PK) 有關、與伺服器編號無關；`share_key_gen`/`share_verify`/`encrypt`/`validate_ct`/`decrypt` 都可傳入預先算好的 `temp` 避免重複計算 |
| `share_key_gen(i, SK_i, ID, PK, v_i, temp=None)` | 伺服器 $i$ 為身份 ID 產生金鑰份額 $(w_{i,0}, w_{i,1}) \in \mathbb{G}_1 \times \mathbb{G}_2$ |
| `share_verify(i, ID, share, PK, v_i, temp=None)` | 驗證單一份額的正確性：1 條驗證等式（3 個 pairing 項），批次成 **1 次 final exponentiation** 而非 3 次獨立配對 |
| `combine_shares(shares, k)` | Lagrange 插值合併 k 個份額為完整解密金鑰 $(w_0, w_1)$ |
| `encrypt(PK, ID, M, temp=None)` | 加密（使用快取的 pairing 常數，**不需線上 pairing**） |
| `validate_ct(ID, ct, PK, temp=None)` | 驗證密文完整性：1 條驗證等式（2 個 pairing 項），批次成 **1 次 final exponentiation** |
| `decrypt(ID, dID, ct, PK, skip_validation=False)` | 解密：ValidateCT（2 項 → 1 次 final exp）+ 一致性驗證（2 項 → 1 次 final exp，重用 `pairing_const_raw`）+ 金鑰重構比值（2 項 → 1 次 final exp）= 3 次 final exponentiation（而非優化前的 6 次）。`skip_validation=True` 可讓已呼叫過 `validate_ct()` 的呼叫端跳過內部重複驗證 |

> **設計重點**：BBH 的解密成本原本是 TB-IBE 的 6 倍（6 次配對 vs. 1 次），因為它在每次解密時都必須重新驗證密文和金鑰的一致性。TB-IBE 將一致性驗證移到 `ObtainKey` 階段（只做一次），從而大幅降低每次解密的成本。優化後（final exponentiation 批次化，以及修正 `pairing_check()` 改用 py_ecc 較快的 final exponentiation 實作）兩者成本都下降，實測比值縮小到約 **3.8 倍**（BBH ≈ 1088 ms vs. TB-IBE ≈ 283 ms，$n=k=10$）；細節見 `performance_report.md` Section F/H。

### 5. 實體封裝 — `tbibe/entities/wrapper.py`

> **僅適用於 TB-IBE 方案。**

| 類別 | 職責 |
|:---|:---|
| `User` | 封裝使用者端操作：產生盲化因子、請求憑證、收集份額、重構私鑰、加解密 |
| `ICA` | 封裝身份認證機構：管理 Ed25519 金鑰對、簽發/驗證憑證 |
| `KGC` | 封裝金鑰生成中心：持有秘密份額、簽發局部金鑰 |

### 6. 測試 — `tests/`

| 檔案 | 測試對象 | 重點 |
|:---|:---|:---|
| `test_protocol.py` | TB-IBE | 完整協議流程（setup → DKG → cert → issue → obtain → encrypt → decrypt） |
| `test_encrypt_decrypt.py` | TB-IBE | 基本加解密正確性 |
| `test_consistency.py` | TB-IBE | **Theorem 4 驗證**：惡意 KGC 注入錯誤份額時的偵測與阻斷 |
| `test_lagrange.py` | 共用 | Shamir 秘密分享與 Lagrange 插值的數學正確性 |
| `test_pairing.py` | 共用 | BLS12-381 底層配對運算的正確性（雙線性、非退化等） |
| `test_emura.py` | Emura | 端到端加解密 + 無效憑證阻斷 |
| `test_bbh.py` | BBH | 門檻重構 + 份額驗證 + 惡意份額偵測 |
| `run_benchmark.py` | 全部 | 微觀基準測量 + 三方案全流程效能對照 |

---

## 三個方案的架構設計差異

| 面向 | TB-IBE（本論文） | Emura et al. | BBH Threshold IBE |
|:---|:---|:---|:---|
| **架構風格** | 分層架構（protocols/ + scheme/ + entities/） | 扁平架構（單一檔案 emura.py） | 扁平架構（單一檔案 bbh.py） |
| **金鑰管理** | 由 `protocols/` 的 4 個模組負責完整生命週期 | 全部寫在 emura.py 內 | 全部寫在 bbh.py 內 |
| **實體封裝** | 有（wrapper.py 定義 User/ICA/KGC 類別） | 無 | 無 |
| **共用元件** | `shamir.py`（門檻）+ `signatures.py`（憑證） | `signatures.py`（憑證） | `shamir.py`（門檻） |
| **設計原因** | 作為主方案，需要完整的模組化架構供後續擴展 | 作為對照組，只需 benchmark 用的函式呼叫 | 作為對照組，只需 benchmark 用的函式呼叫 |

---

## 技術堆疊

| 項目 | 選擇 |
|:---|:---|
| **語言** | Python 3.x |
| **橢圓曲線** | BLS12-381（Type-3 非對稱配對） |
| **配對庫** | `py_ecc`（純 Python，用於原型驗證） |
| **簽章** | Ed25519（`cryptography` 套件） |
| **測試框架** | pytest |
| **套件管理** | pip + pyproject.toml |
