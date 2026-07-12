# TB-IBE Performance Analysis 實作計畫書（v2：對照完整論文重新校準）

這版計畫書是讀過你完整論文（Introduction 到 Section V Security Analysis 的 Theorem 1-4、Lemma 1）之後重新產出的，跟上一版的差異是：所有運算量公式、比較維度都直接對照你論文裡**已經存在的演算法名稱與定理編號**，不再是通用模板。

---

## 0. 章節安排：這節要插在哪裡

你目前的論文結構是：

```
I. Introduction（含 Organization 段落）
II. Preliminaries
III. TBIBE（定義 + 三個安全遊戲 IND-ANON-CPA/KGC/ICA）
IV. Proposed Scheme（Setup, ICA.Setup, KGC.Setup, ICA.Cert, ObtainKey/IssueKey, Encrypt, Decrypt）
V. Security Analysis（Theorem 1-3 game-hopping + Theorem 4/Lemma 1 decryption consistency）
VI. Conclusion
```

Performance Analysis 應該插在 **Security Analysis 之後、Conclusion 之前**，變成新的 Section VI，Conclusion 遞延為 Section VII。

**這會產生一個需要你回頭處理的不一致**：你 Introduction 的 Organization 段落目前寫的是「Section V gives the security proofs... Section VI concludes the paper」，這句話沒有提到效能分析。等你確定要新增這節時，記得把 Organization 段落改成：

> Section V gives the security proofs and the decryption consistency theorem. Section VI presents the performance analysis. Section VII concludes the paper.

這不是這份計畫書的任務範圍，但屬於同一批要做的事，先列在這裡避免你之後漏掉。

---

## 1. Phase 0：範疇界定（先做）

跟上一版一樣，先決定兩件事：

1. **要不要跟其他門檻/盲化 IBE 方案做橫向比較**（若要，需要你提供 1-3 篇實際論文）
2. **py_ecc 版本的 hash-to-curve 與 $\mathbb{G}_T$ 指數運算 API 是否可用**

新增第三個決策點，因為讀完你的完整證明後發現這是值得做的事：

3. **要不要做「主動攻擊者」的實測示範**——你的 Theorem 4（Perfect Decryption Consistency）證明了即使惡意 KGC 提交偽造的 $\mu_i'$，使用者的驗證公式 $e(\mu_i,g)=e(u_i,v_i)$ 也一定能抓到，不會讓使用者重建出錯誤金鑰。這件事除了理論證明之外，也可以在 Phase 5 用一個小實驗**實際跑一次**：故意讓某個 KGC 回傳偽造份額，展示系統確實拒絕/正確排除它。這在老師的論文裡沒有對應的東西（因為 rABEKS 沒有這種 unconditional robustness 定理），但對你的論文是加分項，因為它把 Theorem 4 從純數學證明變成看得到的行為展示。是否要做這個實驗，請你決定。

---

## 2. Phase 1：功能比較表

你已經有四個形式化定理，比較表的欄位應該直接對應它們，而不是重新發明一套：

| 欄位 | 對應你論文的位置 |
|---|---|
| Escrow-free（dealer-free MSK） | Section IV, `KGC.Setup` |
| Identity-blind from individual KGC | Section IV, Fig. 1 協議（$u_i$ 的盲化結構） |
| Security against malicious users | Theorem 1 (IND-ANON-CPA) |
| Security against colluding KGC coalition ($<k$) | Theorem 2 (IND-ANON-KGC) |
| Security against semi-honest ICA + colluding KGCs ($<k$) | Theorem 3 (IND-ANON-ICA) |
| Public share verifiability | Fig. 1，$e(\mu_i,g)=e(u_i,v_i)$ |
| Unconditional decryption consistency | Theorem 4 + Lemma 1 |
| Security model | Random Oracle Model（Theorem 1-3）／無條件（Theorem 4） |
| Hard assumption | DBDH |

這張表不需要跑任何程式，是把你已經證明完的東西整理成一覽表，可以最先完成。

**若做橫向比較**：加一欄列出比較對象在同樣維度上的表現（例如 Emura et al. 在「Security against colluding KGC coalition」這欄應該是「N/A（single KGC，無此概念）」，在「Unconditional decryption consistency」這欄也應該是「N/A」，因為單一 KGC 架構沒有 threshold 驗證機制可言）。

---

## 3. Phase 2：理論運算量表

逐一對照你 Section IV 的六個演算法/協議步驟。符號沿用上一版建議的細分記法（因為你的實作是 BLS12-381 非對稱配對，$u_i,\mu_i,sk_{ID}$ 在 $\mathbb{G}_1$，$v_i$ 在 $\mathbb{G}_2$）：

$T_{e,1}/T_{e,2}/T_{e,T}$：三個群各自的指數運算；$T_p$：配對；$T_h$：hash-to-curve；$T_{s,1}/T_{s,2}/T_g$：三個群各自的群運算；$T_m$：$\mathbb{Z}_p$ 模乘；$T_{inv}$：模反元素。

### `Setup`（一次性）
負責產生 $\mathcal{G}$，忽略不計。

### `ICA.Setup`（一次性）
$\mathsf{Sig.KeyGen}(\lambda)$，成本取決於簽章方案（見下方「待確認事項」）。

### `KGC.Setup`（一次性，DKG）
你論文原文只寫「the $n$ KGCs interactively execute a secure DKG protocol」，沒有展開子步驟。**這是目前唯一一個我完全無法從你論文推導出精確公式的地方**，需要你提供實際 DKG 子協議的偽代碼。若是標準 Pedersen-style DKG，佔位公式參考上一版文件（每個 KGC 約 $k\cdot T_{e,2}$ 承諾 + $(n-1)\cdot T_{e,2}$ 驗證其他人的份額）。

### `ICA.Cert`（每個使用者註冊一次，涉及 $|\mathcal{I}|$ 個索引）
對每個 $i\in\mathcal{I}$：
$$
u_i=H(ID)\cdot g^{td_i}: T_h+T_{e,1}+T_{s,1} \qquad \sigma_i=\mathsf{Sig.Sign}(ik_{\mathit{ICA}},u_i): \text{視簽章方案而定}
$$

### `IssueKey`（KGC 端，Fig. 1 右欄，每個 KGC 每次請求一次）
$$
\mathsf{Sig.Verify}(vk_{\mathit{ICA}},u_i,\sigma_i): \text{視簽章方案而定} \qquad \mu_i=(u_i)^{SK_i}: T_{e,1}
$$

### `ObtainKey`（User 端，Fig. 1 左欄，$|S|=k$）
這是全篇成本最高的一步，逐行對照 Fig. 1：
1. 驗證 $k$ 個份額 $e(\mu_i,g)=e(u_i,v_i)$：$2k\cdot T_p$
2. 計算 $k$ 個 Lagrange 係數 $\lambda_i=\prod_{j\in S,j\neq i}\frac{-j}{i-j}$：約 $2k(k-1)\cdot T_m + k\cdot T_{inv}$
3. $y_{\text{raw}}=\prod\mu_i^{\lambda_i}$：$k\cdot T_{e,1}+(k-1)\cdot T_{s,1}$
4. $D=\prod v_i^{\lambda_i\cdot td_i}$：$k\cdot T_m$（先算 $\lambda_i\cdot td_i$）$+k\cdot T_{e,2}+(k-1)\cdot T_{s,2}$
5. $sk_{ID}=y_{\text{raw}}\cdot D^{-1}$：$T_{s,1}$（含一次反元素）

$$
T_{\mathsf{ObtainKey}} = 2k\cdot T_p + k\cdot T_{e,1} + k\cdot T_{e,2} + 2k\cdot T_{s,1} + (k-1)\cdot T_{s,2} + (2k^2-k)\cdot T_m + k\cdot T_{inv}
$$

這條公式跟 $k$ 呈平方成長（Lagrange 係數那步是 $O(k^2)$ 次模乘），是你論文裡最值得在 Discussion 段落誠實揭露的成長曲線，也是 Phase 5 建議畫成折線圖的對象。

### `Encrypt`
$$
u_{ID}=H(ID): T_h \quad C_1=g^r: T_{e,1} \quad e(u_{ID},Y): T_p \quad e(u_{ID},Y)^r: T_{e,T} \quad M\cdot(\cdot): T_g
$$
$$
T_{\mathsf{Encrypt}} = T_h+T_{e,1}+T_p+T_{e,T}+T_g
$$

### `Decrypt`
$$
K=e(sk_{ID},C_1): T_p \qquad M=C_2/K: T_g \qquad T_{\mathsf{Decrypt}}=T_p+T_g
$$

### 密文/金鑰長度
$$
|C|=|\mathbb{G}_1|+|\mathbb{G}_T|,\qquad |sk_{ID}|=|\mathbb{G}_1|
$$

**待你確認/補齊：**
- [ ] `KGC.Setup` DKG 子協議的實際步驟
- [ ] 簽章方案（影響 `ICA.Cert`、`IssueKey`）
- [ ] （若做橫向比較）比較對象論文的演算法細節

---

## 4. Phase 3：元件 Benchmark 表

沿用上一版的 py_ecc 腳本骨架（$T_{e,1},T_{e,2},T_{e,T},T_p,T_h,T_{s,1},T_{s,2},T_g,T_m,T_{inv}$ 十個運算單位）。這裡重申一個關鍵準確性提醒：

**BLS12-381 元素大小（不要沿用 Fan et al. 論文裡「全部當 256 bits」的簡化）：**

| 群 | 壓縮後大小 |
|---|---|
| $\mathbb{Z}_p$ | 32 bytes |
| $\mathbb{G}_1$ | 48 bytes |
| $\mathbb{G}_2$ | 96 bytes |
| $\mathbb{G}_T$ | 576 bytes（未壓縮） |

你的 $v_i\in\mathbb{G}_2$、密文的 $C_2\in\mathbb{G}_T$，這兩處如果誤用 256 bits 假設會系統性低估大小。

**任務清單：**
- [ ] 確認 py_ecc 版本的 hash-to-curve 與 $\mathbb{G}_T$ 指數 API
- [ ] 執行 benchmark，記錄硬體規格
- [ ] 決定 trial 次數（建議 ≥1000）

---

## 5. Phase 4：通訊與儲存開銷

對照 Fig. 1 協議，逐項數：

- **User 端儲存**：$sk_{ID}$（1 個 $\mathbb{G}_1$）+ 暫存的 $\mathit{TD}=\{td_i\}$（$|\mathcal{I}|$ 個 $\mathbb{Z}_p$，金鑰重建完成前）
- **`ObtainKey`/`IssueKey` 單輪通訊量**：$M_{\mathit{user},i}=(u_i,\sigma_i)$（1 個 $\mathbb{G}_1$ + 簽章大小）× $k$ 個 KGC 來回
- **密文傳輸量**：$C=(C_1,C_2)$，1 個 $\mathbb{G}_1$ + 1 個 $\mathbb{G}_T$

套用 Phase 3 的元素大小表換算成實際 bytes。

---

## 6. Phase 5：實測與圖表

**建議圖表：**
1. `KGC.Setup`（DKG）耗時 vs. $n$
2. `ObtainKey` 耗時 vs. $k$（對應第 3 節推出的 $O(k^2)$ 公式，這張圖直接呈現我們先前摘要討論確認過的「輸出常數大小、但簽發協議開銷隨 $k$ 成長」的誠實揭露）
3. `Encrypt`/`Decrypt` 單次耗時
4. 儲存/通訊開銷 vs. $k$

**若 Phase 0 決定要做（新增項）：主動攻擊者示範**
5. 模擬一個惡意 KGC 提交偽造的 $\mu_i'\neq u_i^{SK_i}$，展示驗證公式 $e(\mu_i,g)=e(u_i,v_i)$ 確實拒絕它，使用者仍能用其餘 $\ge k$ 個誠實份額正確重建 $sk_{ID}$，或在誠實份額不足 $k$ 個時正確輸出 $\bot$。這是 Theorem 4 / Lemma 1 的實作級展示，不是重新證明，只是用實測資料佐證你已經證過的東西。

**任務清單：**
- [ ] 端到端計時腳本（不是元件級，是完整跑 `KGC.Setup`、`ObtainKey`+`IssueKey`、`Encrypt`、`Decrypt`）
- [ ] 決定 $n,k$ 掃描範圍
- [ ] （若做）設計主動攻擊者示範的具體測試案例

---

## 7. Phase 6（可選）：橫向比較與百分比敘述

只有 Phase 0 決定要做、且 Phase 1-5 都有真實數字後才進行，需要比較對象論文的完整演算法細節（需你提供）。

---

## 待你確認的事項總表

- [ ] Phase 0：是否橫向比較（需提供論文）；是否做主動攻擊者實測示範
- [ ] Phase 2：`KGC.Setup` DKG 子協議實際步驟
- [ ] Phase 2：確認簽章方案
- [ ] Phase 3：py_ecc API 確認、硬體規格
- [ ] Phase 5：$n,k$ 掃描範圍
- [ ] 論文層級：完成後記得回頭修 Introduction 的 Organization 段落，把 Performance Analysis 加進章節列表
