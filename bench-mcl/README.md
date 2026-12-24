# bench-mcl：TB-IBE、E-17、BBH 的新 benchmark

這個資料夾是重新寫的。三個方案都用同一個函式庫實作：C#（.NET 8）呼叫 mcl v4.49，曲線是 BLS12-381；簽章用 libsodium 的 Ed25519。

## 1. 準備（Windows）

1. 安裝 .NET 8 SDK（x64）：<https://dotnet.microsoft.com/download/dotnet/8.0>。或在 PowerShell 執行 `winget install Microsoft.DotNet.SDK.8`。
2. 關掉再重開 PowerShell，輸入 `dotnet --version`，應顯示 8 開頭的版本。
3. 畫圖需要 Python 與兩個套件：`python -m pip install -r scripts\requirements.txt`。

`native\win-x64\mcl.dll` 已附上，不需要 C++ 編譯器。第一次編譯會從 NuGet 下載 libsodium。

## 2. 執行

先短跑一次，確認環境沒問題。短跑的數字不可用於論文。

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run.ps1 -Quick
```

正式執行前接上電源、使用高效能電源計畫，並關閉其他程式：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run.ps1
```

腳本依序編譯、測試、核對運算次數、計時、分析。測試或次數有一項不符就停止，不會計時。結果寫到新的 `results\<日期-時間>\`。

## 3. 輸出

| 檔案 | 內容 |
| --- | --- |
| `raw_timings.csv` | 每一次量測，單位 ns，含該輪的重建集合與是否發生垃圾回收 |
| `summary.csv` | 各項中位數與四分位距；合併時間另分整數與非整數 Lagrange 係數兩類 |
| `composites.csv` | 使用者取鑰、端到端、Setup 等由實測值相加的項目，不是網路實測 |
| `break_even.csv` | 級別 2 與 w_i 查表的預計算成本、每次取鑰省下的時間、回本次數 |
| `ratios.csv` | TB-IBE 對各對手的比值、95% 信賴區間與判定 |
| `op_counts.csv` | 程式實際計數與公式 |
| `consistency.csv` | 次數乘 microbench 與實測的差異、原生呼叫的開銷占比 |
| `microbench.csv`、`sizes.csv`、`warmup.csv` | 單一運算時間、實際序列化大小、暖機次數 |
| `network_estimate.csv` | 往返次數公式，屬於推估值 |
| `environment.json`、`windows_info.json` | 軟硬體環境 |
| `figures\`、`results_summary.md` | 圖與結果摘要 |

`level` 是預計算級別：1 只預算全系統常數，2 再加上每個 KGC 的公開值（TB-IBE 是 v_i 的 lines，BBH 是 e(g2, u_i)）。TB-IBE 的 w_i 查表另列，不屬於級別 2。`config` 是 BBH 的四種 Type-3 配置。

## 4. 程式結構

| 檔案 | 內容 |
| --- | --- |
| `src/TbIbe.cs` | TB-IBE，照論文的 `sec:construction` 與 `sec:instantiation` |
| `src/Emura.cs` | E-17，單一 KGC |
| `src/Bbh.cs` | BBH Section 3 的四種配置，以及我們延伸的 DKG 版 |
| `src/Dkg.cs` | TB-IBE 的 Pedersen DKG |
| `src/Ops.cs`、`src/FixedBase.cs` | 所有群運算、計數器、固定底查表 |
| `src/Items.cs` | 量測項目與各自的公式 |
| `src/Tests.cs` | 正確性與拒絕測試 |
| `src/Bench.cs`、`src/Sizes.cs` | 計時、計數、環境、大小 |

計時版與計數版是兩個執行檔：`dotnet build -c Release` 與 `dotnet build -c Release -p:Count=true`。

## 5. 使用限制

- 亂數（td、r、檢查用的隨機係數）事先由固定種子產生，不計入時間。這個程式只供量測，不可用來產生真正的金鑰。
- 由種子產生的純量少於 2^254，不是在整個 Zp 上均勻分布，對計時沒有影響。
- 參與者之間傳送的訊息都計入寫出與讀入，讀入含子群檢查。BBH 的 Setup 只算原文 Setup 輸出的值，另含 dealer 把 SK_i 傳給各 KGC。
- BBH 加密用的 e(g1, g2) 不屬於原文的 Setup，由加密者，以及做完整檢查的解密者各自算一次，另列為 `precompute_pairing`。
- 讀取公開參數是每個使用者的一次性成本，三個方案都不併入取鑰與 Setup，由 `read_params_*` 另列，並另算「首次取鑰」：級別 1 取鑰，加上讀取系統常數與 k 個 KGC 的值。
- 密文的寫出與讀入，三個方案都不併入加解密，讀入由 `deser_ct` 另列。
- mcl 使用一般版乘法，不是固定時間版。
- BBH 的批次檢查、先合併再檢查，以及 TB-IBE 的同類項目都是補充量測，不屬於原方案。

## 6. mcl.dll 的來源

mcl v4.49，commit `e9ca88cf92b2bd04551f57f5c8600c512ced0035`，在 Linux 用 MinGW-w64 GCC 13 交叉編譯，指令在 `scripts/build_mcl_mingw.sh`。改了一行 xbyak，見 `third_party/mcl/xbyak-mingw.patch`。mcl 的授權在 `third_party/mcl/COPYRIGHT`。Linux 測試用的 `libmcl.so` 不放進 repo，用 `scripts/build_mcl_linux.sh` 產生。
