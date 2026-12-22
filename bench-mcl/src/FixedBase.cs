// Fixed-base exponentiation shared by all schemes: 32 signed 8-bit windows,
// 128 affine multiples per window. The same recoding serves G1, G2 and GT.
using System;
using System.Runtime.InteropServices;
using static mcl.MCL;

namespace TbibeBench
{
    static unsafe class Recode
    {
        public const int W = 32, T = 128;
        /// <summary>e = sum d[i] 256^i with -127 &lt;= d[i] &lt;= 128. The top digit absorbs the carry because e &lt; 2^255.</summary>
        public static void Digits(int* d, in Fr e)
        {
            byte* b = stackalloc byte[32];
            Native.mclBnFr_serialize(b, 32, e);          // big endian
            int c = 0;
            for (int i = 0; i < W; i++) { int v = b[31 - i] + c; c = v > 128 ? 1 : 0; d[i] = v - (c << 8); }
        }
    }

    public sealed unsafe class Table1
    {
        readonly G1* t; public const int Bytes = Recode.W * Recode.T * 144;
        public Table1() { t = (G1*)NativeMemory.AlignedAlloc(Bytes, 64); }
        public Table1(in G1 g) : this() { Build(g); }
        ~Table1() { NativeMemory.AlignedFree(t); }
        public void Build(in G1 g)
        {
            G1 b = g;
            for (int w = 0; w < Recode.W; w++)
            {
                G1* r = t + w * Recode.T; r[0] = b;
                mclBnG1_dbl(ref r[1], r[0]);
                for (int i = 2; i < Recode.T; i++) mclBnG1_add(ref r[i], r[i - 1], b);
                mclBnG1_dbl(ref b, r[Recode.T - 1]);     // 2 * 128 * b
            }
            Native.mclBnG1_normalizeVec(t, t, Recode.W * Recode.T);
        }
        public void Mul(ref G1 z, in Fr e)
        {
            int* d = stackalloc int[Recode.W]; Recode.Digits(d, e);
            G1 r = default; 
            for (int w = 0; w < Recode.W; w++)
            {
                int v = d[w]; if (v == 0) continue;
                if (v > 0) mclBnG1_add(ref r, r, t[w * Recode.T + v - 1]); else mclBnG1_sub(ref r, r, t[w * Recode.T - v - 1]);
            }
            z = r;
        }
    }

    public sealed unsafe class Table2
    {
        readonly G2* t; public const int Bytes = Recode.W * Recode.T * 288;
        public Table2() { t = (G2*)NativeMemory.AlignedAlloc(Bytes, 64); }
        public Table2(in G2 g) : this() { Build(g); }
        ~Table2() { NativeMemory.AlignedFree(t); }
        public void Build(in G2 g)
        {
            G2 b = g;
            for (int w = 0; w < Recode.W; w++)
            {
                G2* r = t + w * Recode.T; r[0] = b;
                mclBnG2_dbl(ref r[1], r[0]);
                for (int i = 2; i < Recode.T; i++) mclBnG2_add(ref r[i], r[i - 1], b);
                mclBnG2_dbl(ref b, r[Recode.T - 1]);
            }
            Native.mclBnG2_normalizeVec(t, t, Recode.W * Recode.T);
        }
        public void Mul(ref G2 z, in Fr e)
        {
            int* d = stackalloc int[Recode.W]; Recode.Digits(d, e);
            G2 r = default;
            for (int w = 0; w < Recode.W; w++)
            {
                int v = d[w]; if (v == 0) continue;
                if (v > 0) mclBnG2_add(ref r, r, t[w * Recode.T + v - 1]); else mclBnG2_sub(ref r, r, t[w * Recode.T - v - 1]);
            }
            z = r;
        }
    }

    public sealed unsafe class TableT
    {
        readonly GT* t; public const int Bytes = Recode.W * Recode.T * 576;
        public TableT() { t = (GT*)NativeMemory.AlignedAlloc(Bytes, 64); }
        public TableT(in GT g) : this() { Build(g); }
        ~TableT() { NativeMemory.AlignedFree(t); }
        public void Build(in GT g)
        {
            GT b = g;
            for (int w = 0; w < Recode.W; w++)
            {
                GT* r = t + w * Recode.T; r[0] = b;
                for (int i = 1; i < Recode.T; i++) mclBnGT_mul(ref r[i], r[i - 1], b);
                mclBnGT_mul(ref b, r[Recode.T - 1], r[Recode.T - 1]);
            }
        }
        public void Pow(ref GT z, in Fr e)
        {
            int* d = stackalloc int[Recode.W]; Recode.Digits(d, e);
            GT r = default, c = default; bool any = false;
            for (int w = 0; w < Recode.W; w++)
            {
                int v = d[w]; if (v == 0) continue;
                if (v > 0) c = t[w * Recode.T + v - 1]; else mclBnGT_inv(ref c, t[w * Recode.T - v - 1]);   // conjugate
                if (any) mclBnGT_mul(ref r, r, c); else { r = c; any = true; }
            }
            if (!any) mclBnGT_setInt(ref r, 1);
            z = r;
        }
        [DllImport("mcl")] static extern void mclBnGT_setInt(ref GT y, long x);
    }
}
