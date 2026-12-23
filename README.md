# TB-IBE：效能實驗

比較三個方案的 C#（.NET 8）實作，底層用 mcl v4.49 與 BLS12-381：

- **TB-IBE**：Threshold Blind Identity-Based Encryption，主方案。
- **E-17**：Emura、Katsumata、Watanabe，TCS 2022，單一 KGC。
- **BBH**：Boneh、Boyen、Halevi，CT-RSA 2006，門檻但不盲化。

程式、執行方式與輸出說明都在 [bench-mcl](bench-mcl/README.md)。

原先以 Python 與 `py_ecc` 寫的版本已移除，可在 commit `3fa6c6d` 找回。根目錄其他的 `.md` 與 `benchmark_results.json` 是舊版留下的文件與數據，不適用於目前的程式。
