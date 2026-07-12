# TB-IBE 效能分析 實作規格書
## （對照 Emura et al. TCS 2022 與 Boneh-Boyen-Halevi 全文重新校準）

這份文件是給你自己動手實作用的完整規格，涵蓋三個方案：**TB-IBE（你的方案）**、**Emura et al. 配對版方案（修正版公式）**、**BBH Threshold IBE**。目標是讓你用 py_ecc（BLS12-381）把三個方案都實作出來，跑出一份新的、逐項可驗算的 `performance_report.md`。

---

## 0. 實作前必須先做的三個決定

1. **簽章方案**：三個方案的協議裡都需要一個標準數位簽章（$\mathsf{Sig.KeyGen}, \mathsf{Sig.Sign}, \mathsf{Sig.Verify}$）。你之前的報告用 Ed25519，建議延用，因為它跟配對運算完全獨立，不影響曲線選擇。
2. **BBH 的 Setup 要用哪個版本**：BBH 論文正式證明的 `Setup` 是**可信 dealer**版本（dealer 產生多項式 $f$、親手算出所有份額）。如果你想要 dealer-free 版本，需要自己補一個 DKG 子協議（例如 Pedersen-VSS），但這樣做出來的東西**不是** BBH 論文裡實際證明過的方案，必須在報告裡清楚標注這是你自己的擴充，不是原始論文內容。**建議先用可信 dealer 版本**，如實反映論文原文。
3. **群的指派（對稱轉非對稱）**：三個方案原文都用對稱配對 $e:\mathbb{G}\times\mathbb{G}\to\mathbb{G}_T$。比照你自己在 Preliminaries 選項 B 的做法，實作時要決定每個變數落在 $\mathbb{G}_1$ 還是 $\mathbb{G}_2$。下面每個演算法我都已經標好建議的群指派，原則是：**跟配對運算搭配的一邊放 $\mathbb{G}_2$，其餘留在 $\mathbb{G}_1$**（跟你自己 TB-IBE 目前的指派邏輯一致）。

---

## 1. 運算單位 Benchmark（Table 3 對應）

跟你原本的 Table 3 一致，補齊完整清單：

| 符號 | 意義 |
|---|---|
| $T_{e,1}$ | $\mathbb{G}_1$ 指數/純量乘法 |
| $T_{e,2}$ | $\mathbb{G}_2$ 指數/純量乘法 |
| $T_{e,T}$ | $\mathbb{G}_T$ 指數 |
| $T_p$ | 一次雙線性配對 |
| $T_h$ | Hash-to-$\mathbb{G}_1$ |
| $T_{s,1}$ | $\mathbb{G}_1$ 點加法/乘法 |
| $T_{s,2}$ | $\mathbb{G}_2$ 點加法/乘法 |
| $T_g$ | $\mathbb{G}_T$ 乘法/除法 |
| $T_m$ | $\mathbb{Z}_p$ 模乘 |
| $T_{inv}$ | $\mathbb{Z}_p$ 模反元素 |
| $T_{sign}$ | Ed25519 簽章 |
| $T_{verify}$ | Ed25519 驗證 |
| $T_{sig.kg}$ | Ed25519 金鑰產生 |

沿用你之前的 py_ecc benchmark 腳本骨架即可，記得補上 $T_{sig.kg}$（之前是假設值，這次直接量測）。

---

## 2. Emura et al.（TCS 2022, Section 5.1 配對版方案）——修正版演算法規格

### `KGC.KeyGen`
```
輸入: params
x ← Z_p (random scalar)
Y = g2^x                          # Y ∈ G2
輸出: mpk=Y, msk=x
```
成本：$1\times T_{e,2}$

### `ICA.KeyGen`
```
(vkSig, skSig) ← Sig.KeyGen()
輸出: vk=vkSig, ik=skSig
```
成本：$T_{sig.kg}$

### `ICA.Cert(vk, ik, ID)`
```
u_ID = H(ID)                      # u_ID ∈ G1, hash-to-curve
y1 ← Z_p (random)
u1 = g1^y1                        # G1 指數
u2 = u_ID * u1                    # G1 群運算，得到 u_{ID,2}
sigma = Sig.Sign(skSig, u2)
輸出: cert=(u2, sigma), td=y1
```
成本：$T_h + T_{e,1} + T_{s,1} + T_{sign}$

### `IssueKey`（KGC 端）
```
輸入: cert=(u2, sigma), mpk, msk=x
若 Sig.Verify(vk, u2, sigma) 失敗: 輸出 ⊥
否則: y2 = u2^x                   # G1 指數（u2 ∈ G1，x 是純量）
輸出: y2
```
成本：$T_{verify} + T_{e,1}$

### `ObtainKey`（使用者端）
```
輸入: y2, td=y1, mpk=Y
Y_inv_y1 = Y^(-y1)                # G2 指數（Y ∈ G2）
```
**⚠️ 重要卡點**：這裡出現跟 TB-IBE 完全一樣的群不匹配問題——$y_2\in\mathbb{G}_1$（因為它是 $u_2^x$，$u_2\in\mathbb{G}_1$），但 $Y^{-y_1}$ 若用 $Y\in\mathbb{G}_2$ 算出來會落在 $\mathbb{G}_2$，兩者無法相乘。**這代表 Emura 這篇論文的原始寫法（對稱配對）如果直接套用到 Type-3 非對稱曲線，一樣會卡住**，需要比照你自己的解法：讓 $Y$ 或 $y_1$ 相關的量也有一份 $\mathbb{G}_1$ 版本。

建議做法：讓 KGC 額外公佈 $Y'=g_1^x\in\mathbb{G}_1$（跟你 TB-IBE 的 $v_i'$ 解法完全同構），`ObtainKey` 改成：
```
Y'_inv_y1 = (Y')^(-y1)            # G1 指數
e_ID = y2 * Y'_inv_y1             # G1 群運算
輸出: skID = e_ID
```
成本：$T_{e,1} + T_{s,1}$

**這是一個很值得寫進論文的發現**：不只是你的 TB-IBE，連你比較對象 Emura 的方案本身，套用到非對稱曲線上都需要同樣的雙重公鑰修正。這代表你的 Preliminaries 選項 B 免責聲明（Type-3 標準轉換）不只適用於你自己的方案，也適用於整個這條研究脈絡的論文，可以讓你的免責聲明寫得更有底氣。

### `Encrypt(mpk, ID, M)`
```
u_ID = H(ID)                      # G1
s ← Z_p
c0 = g2^s                         # G2 指數（要跟 Y ∈ G2 配對用）
pairing_val = e(u_ID, Y)          # 配對: G1 x G2 -> GT
c1 = M * pairing_val^s            # GT 指數 + GT 群運算
輸出: ct=(c0, c1)
```
成本：$T_h + T_{e,2} + T_p + T_{e,T} + T_g$

### `Decrypt(skID, ct)`
```
K = e(skID, c0)                   # 配對: G1 x G2 -> GT
M = c1 / K                        # GT 群運算
```
成本：$T_p + T_g$

---

## 3. BBH Threshold IBE（Section 3 全文）——完整演算法規格

**⚠️ 這是可信 dealer 版本，Setup 階段 dealer 短暫持有完整 $\mathit{MSK}$，跟 TB-IBE 的 dealer-free DKG 本質不同，實作與報告時務必標注清楚。**

### `Setup(n, k)`
```
選 g1, g2_base, h1 ∈ G1（三個獨立生成元，用你自己的 G1 生成元加隨機指數產生）
選隨機 degree k-1 多項式 f ∈ Z_p[X]
alpha = f(0)
g1_alpha = g1^alpha               # G1 指數，這是 "g1" in paper notation renamed
對每個 i=1..n:
    SK_i = g2_base^f(i)           # G2 指數（作為每個伺服器的 master key share）
    v_i  = g1^f(i)                # G1 指數（公開驗證金鑰）
輸出: PK=(g1, g1_alpha, g2_base, h1), VK=(v_1,...,v_n), {SK_i}
```
成本：$(2n+1)\times T_{e,1} + n\times T_{e,2}$（略調整過群指派，因為 $SK_i$ 要在之後跟配對搭配，放 $\mathbb{G}_2$；$v_i$ 留在 $\mathbb{G}_1$）

**這是一次性系統初始化成本，n 越大越貴，因為要幫每一個伺服器都算一次份額和驗證金鑰。**

### `ShareKeyGen(i, SK_i, ID)`（伺服器端，每個索引每次請求）
```
r ← Z_p
temp = g1_alpha^ID * h1           # G1: 先算 g1^ID，再乘 h1 (H(ID) 的角色由 g1_alpha^ID 扮演)
w_i0 = SK_i * temp^r              # 注意：SK_i ∈ G2，temp^r ∈ G1，這裡也會卡群不匹配問題！
w_i1 = g1^r                       # G1 指數
```
**⚠️ 這裡也出現群不匹配**：$SK_i\in\mathbb{G}_2$（因為配對驗證需要），但 $w_{i,0}=SK_i\cdot(\cdots)^r$ 這個乘法要求兩個運算元同群。跟前面 Emura 的情況一樣，需要引入 $SK_i$ 的 $\mathbb{G}_1$ 版本（雙重金鑰）。

修正後：
```
r ← Z_p
temp = g1_alpha^ID * h1           # G1
w_i0 = SK_i' * temp^r             # SK_i' 是 SK_i 的 G1 版本，G1 乘法
w_i1 = g1^r                       # G1 指數
```
成本：$3\times T_{e,1} + 2\times T_{s,1}$

### `ShareVerify(ID, θ_i)`（使用者端，每個份額驗證一次）
```
temp = g1_alpha^ID * h1           # G1
check: e(v_i, g2_base) * e(temp, w_i1) == e(g1, w_i0)
```
成本：$T_{e,1} + T_{s,1} + 3\times T_p + T_g$

### `Combine({θ_1,...,θ_k})`（使用者端）
```
計算 Lagrange 係數 λ_1,...,λ_k
w0 = product(w_i0 ^ λ_i)          # G1
w1 = product(w_i1 ^ λ_i)          # G1
輸出: dID = (w0, w1)
```
成本：$2k\times T_{e,1} + 2(k-1)\times T_{s,1} + O(k^2)\times T_m$（Lagrange 係數）

### `Encrypt(PK, ID, M)`
```
pairing_const = e(g1_alpha, g2_base)   # 可預先算好，系統層級常數
s ← Z_p
A = M * pairing_const^s           # GT 指數 + GT 群運算
B = g1^s                          # G1 指數
temp = g1_alpha^ID * h1           # G1
C1 = temp^s                       # G1 指數
輸出: C=(A, B, C1)
```
成本（若 `pairing_const` 已預先算好）：$T_{e,T} + T_g + 3\times T_{e,1} + T_{s,1}$

### `ValidateCT(ID, C)`
```
temp = g1_alpha^ID * h1
check: e(B, temp) == e(C1, g1)
```
成本：$T_{e,1} + T_{s,1} + 2\times T_p$

### `Decrypt(ID, dID, C)`——**每一次解密都重新做完整驗證**
```
若 ValidateCT(ID, C) 失敗: 輸出 ⊥
temp = g1_alpha^ID * h1（可與 ValidateCT 共用，不必重算）
consistency_check = e(pairing_const) * e(temp, w1) == e(g1, w0)
若失敗: 輸出 ⊥
M = A * e(C1, w1) / e(B, w0)
輸出: M
```
成本（假設 `temp` 與 `pairing_const` 皆已快取重用，不重複計算）：
$$T_{ValidateCT} + T_{consistency} + T_{final} = (2T_p) + (2T_p+T_g) + (2T_p+2T_g) = 6\times T_p + 3\times T_g$$

**這是 BBH 跟 TB-IBE 效能差異最大的地方**——每次呼叫 `Decrypt` 都要付出 6 次配對，你只要 1 次。實作時務必把這個「每次解密都重驗證」的行為完整實作出來（不要偷懶只做最後解密那步），這樣量出來的數字才誠實反映 BBH 論文原文的設計。

---

## 4. 新版 `performance_report.md` 建議產出結構

實作完成後，建議按以下結構重寫報告（沿用你原本 A-F 的分節邏輯，新增第 G 節）：

- **A. Functional Comparison**：加入 BBH 那一列，`Public Share Verifiability` 標 Yes（3 pairings/share，比你貴），`Escrow-free Setup` 那格要標注「trusted-dealer at generation, escrow-free thereafter」而不是單純的 Yes，`Decryption Consistency (unconditional)` 也要標 Yes 並在正文附近加一句承認 BBH 是先驅概念。
- **B. Theoretical Complexity Analysis**：三個方案並列（TB-IBE / Emura 修正版 / BBH-TIBE），**務必拿掉「50% pairing reduction」那句話**，改成誠實描述：TB-IBE 和 Emura 的 Decrypt 成本相同（$T_p+T_g$），BBH 因每次重新驗證而顯著較高。
- **C. Primitive Micro-benchmarks**：補上 $T_{sig.kg}$ 的實測值。
- **D. Communication and Storage Overhead**：Emura 修正後的雙重公鑰（$Y,Y'$）會多出一個 $\mathbb{G}_1$ 元素的公開儲存成本，BBH 的驗證金鑰向量 $(v_1,\dots,v_n)$ 也要列入系統層級（非使用者層級）的儲存成本。
- **E. Experimental Evaluation**：新增 BBH 那組數字，$n,k$ 掃描範圍建議跟 TB-IBE 用同一組，才能直接對照畫在同一張圖上。
- **F. Discussion**：新增一段講清楚「BBH 把穩健性成本攤銷到每次解密 vs. TB-IBE/Emura 把成本集中在金鑰核發階段」這個架構差異，這段可以直接引用第 3 節推導出的 $6T_p$ vs $T_p$ 數字。
- **G.（新增）Relationship to Prior Consistency Notions**：一小段文字，承認 BBH 的 "Key Generation Consistency" 是 Theorem 4 概念的先驅，並清楚定位你的新增貢獻（盲化 + ICA 設定下的一致性）。

---

## 5. 實作時的驗證檢查清單（避免重蹈上一輪的錯誤）

- [ ] Emura 和 BBH 的協議裡，凡是有「兩條路徑合併成同一把金鑰」的步驟（Emura 的 `ObtainKey`、BBH 的 `ShareKeyGen`/`Combine`），都要確認兩邊運算元真的同群，不能有一邊 $\mathbb{G}_1$、一邊 $\mathbb{G}_2$ 卻直接相乘——上面已經幫你標好每一處卡點和修正方式。
- [ ] BBH 的 `Decrypt` 一定要真的把 `ValidateCT` + 一致性檢查 + 最終解密全部跑一遍，不要只做最後一步（否則量出來的數字會失真，重演上一輪 Key Extract 漏掉驗證步驟的問題）。
- [ ] 每個方案的端到端計時要包含完整流程（金鑰核發 + 加密 + 解密），不要只測元件。
- [ ] 跑完之後，务必用元件 benchmark（Table 3 的數字）反推驗算端到端數字，確認公式跟實測吻合（就像我們前幾輪一直在做的交叉驗算習慣）。

---

## 6. 尚待你決定的事項

- [ ] BBH 的 dealer-free DKG 是否要另外補（不建議，除非你想額外做一個「BBH + DKG 擴充版」的變體，且要清楚標注這是你自己的延伸不是原始論文內容）
- [ ] Emura 修正後的雙重公鑰 $(Y,Y')$ 設計是否要在報告裡明講「這是我們替 Emura 方案做的同樣的非對稱轉換，不是原始論文內容」
- [ ] BBH-TIBE 的 $n,k$ 掃描範圍是否要跟 TB-IBE 完全一致
