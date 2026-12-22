// Every group operation used by the three schemes goes through class O.
// In the counting build each call increments a counter named after the notation
// of the implementation plan; in the timing build the counter calls vanish.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using static mcl.MCL;

namespace TbibeBench
{
    public static unsafe class Native
    {
        const string M = "mcl", S = "libsodium";
        [DllImport(M)] public static extern int mclBn_getUint64NumToPrecompute();
        [DllImport(M)] public static extern int mclBn_getVersion();
        [DllImport(M)] public static extern void mclBn_precomputeG2(ulong* buf, in G2 q);
        [DllImport(M)] public static extern void mclBn_precomputedMillerLoop(ref GT f, in G1 p, ulong* q);
        [DllImport(M)] public static extern void mclBn_precomputedMillerLoop2(ref GT f, in G1 p1, ulong* q1, in G1 p2, ulong* q2);
        [DllImport(M)] public static extern void mclBn_precomputedMillerLoop2mixed(ref GT f, in G1 p1, in G2 q1, in G1 p2, ulong* q2);
        [DllImport(M)] public static extern void mclBn_verifyOrderG1(int on);
        [DllImport(M)] public static extern void mclBn_verifyOrderG2(int on);
        [DllImport(M)] public static extern void mclBnG1_normalizeVec(G1* y, G1* x, ulong n);
        [DllImport(M)] public static extern void mclBnG2_normalizeVec(G2* y, G2* x, ulong n);
        [DllImport(M)] public static extern ulong mclBnFr_serialize(byte* buf, ulong max, in Fr x);
        [DllImport(M)] public static extern int mclBnFr_setBigEndianMod(ref Fr x, byte* buf, ulong n);

        [DllImport(S)] public static extern int sodium_init();
        [DllImport(S)] public static extern IntPtr sodium_version_string();
        [DllImport(S)] public static extern int crypto_sign_seed_keypair(byte[] pk, byte[] sk, byte[] seed);
        [DllImport(S)] public static extern int crypto_sign_detached(byte[] sig, ulong* len, byte[] m, ulong n, byte[] sk);
        [DllImport(S)] public static extern int crypto_sign_verify_detached(byte[] sig, byte[] m, ulong n, byte[] pk);
    }

    /// <summary>Line functions of one fixed G2 point (unmanaged, never moved by the GC).</summary>
    public sealed unsafe class Lines
    {
        public readonly ulong* P;
        public static int Bytes => 8 * Native.mclBn_getUint64NumToPrecompute();
        public Lines() { P = (ulong*)NativeMemory.AlignedAlloc((nuint)Bytes, 64); }
        public Lines(in G2 q) : this() { Native.mclBn_precomputeG2(P, q); }   // set-up time only, not counted
        ~Lines() { NativeMemory.AlignedFree(P); }
    }

    /// <summary>How a mixed Miller loop without a direct mcl function is assembled.</summary>
    public enum Split { TwoPlusOne, MixedPlusOne, AllVariable }

    public static unsafe class O
    {
        // ---- counters -------------------------------------------------------
        public static readonly SortedDictionary<string, int> N = new(StringComparer.Ordinal);
        [Conditional("COUNT")] static void C(string op, int k = 1) { N.TryGetValue(op, out int v); N[op] = v + k; }
        public static void Reset() => N.Clear();

        // Chosen by Calibrate.Run on the measuring machine; the fastest split is used.
        public static Split Split12 = Split.TwoPlusOne, Split21 = Split.TwoPlusOne;

        // ---- Zp -------------------------------------------------------------
        public static void ZMul(ref Fr z, in Fr a, in Fr b) { C("Zmul"); mclBnFr_mul(ref z, a, b); }
        public static void ZInv(ref Fr z, in Fr a) { C("Zinv"); mclBnFr_inv(ref z, a); }

        // ---- G1, G2 ---------------------------------------------------------
        public static void E1(ref G1 z, in G1 x, in Fr e) { C("E1"); mclBnG1_mul(ref z, x, e); }
        public static void E2(ref G2 z, in G2 x, in Fr e) { C("E2"); mclBnG2_mul(ref z, x, e); }
        public static void E1f(ref G1 z, Table1 t, in Fr e) { C("E1f"); t.Mul(ref z, e); }
        public static void E2f(ref G2 z, Table2 t, in Fr e) { C("E2f"); t.Mul(ref z, e); }
        public static void ETf(ref GT z, TableT t, in Fr e) { C("ETf"); t.Pow(ref z, e); }
        public static void A1(ref G1 z, in G1 a, in G1 b) { C("A1"); mclBnG1_add(ref z, a, b); }
        public static void S1(ref G1 z, in G1 a, in G1 b) { C("A1"); mclBnG1_sub(ref z, a, b); }
        public static void A2(ref G2 z, in G2 a, in G2 b) { C("A2"); mclBnG2_add(ref z, a, b); }
        public static void M1(ref G1 z, G1[] x, Fr[] e, int n) { C($"M1({n})"); mclBnG1_mulVec(ref z, x, e, n); }
        public static void M2(ref G2 z, G2[] x, Fr[] e, int n) { C($"M2({n})"); mclBnG2_mulVec(ref z, x, e, n); }
        // The same operations with 128-bit exponents (random weights of the batch checks) are counted separately.
        public static void E1s(ref G1 z, in G1 x, in Fr e) { C("E1s"); mclBnG1_mul(ref z, x, e); }
        public static void M1s(ref G1 z, G1[] x, Fr[] e, int n) { C($"M1s({n})"); mclBnG1_mulVec(ref z, x, e, n); }
        public static void M2s(ref G2 z, G2[] x, Fr[] e, int n) { C($"M2s({n})"); mclBnG2_mulVec(ref z, x, e, n); }
        // Conversion to affine coordinates (one field inversion), and construction of one fixed-base table.
        public static void Norm1(ref G1 z) { C("Norm1"); mclBnG1_normalize(ref z, z); }
        public static void Norm2(ref G2 z) { C("Norm2"); mclBnG2_normalize(ref z, z); }
        public static void Tab1(Table1 t, in G1 x) { C("Tab1"); t.Build(x); }
        public static void Tab2(Table2 t, in G2 x) { C("Tab2"); t.Build(x); }
        public static void H1(ref G1 z, byte[] m) { C("H1"); mclBnG1_hashAndMapTo(ref z, m, m.Length); }
        public static void H2(ref G2 z, byte[] m) { C("H2"); mclBnG2_hashAndMapTo(ref z, m, m.Length); }

        /// <summary>x^i for a KGC index i (1..n), by double-and-add.</summary>
        public static void Small1(ref G1 z, in G1 x, int i)
        {
            C("e1");
            G1 b = x, r = x; int top = 30; while (((i >> top) & 1) == 0) top--;
            for (int j = top - 1; j >= 0; j--) { mclBnG1_dbl(ref r, r); if (((i >> j) & 1) != 0) mclBnG1_add(ref r, r, b); }
            z = r;
        }
        public static void Small2(ref G2 z, in G2 x, int i)
        {
            C("e2");
            G2 b = x, r = x; int top = 30; while (((i >> top) & 1) == 0) top--;
            for (int j = top - 1; j >= 0; j--) { mclBnG2_dbl(ref r, r); if (((i >> j) & 1) != 0) mclBnG2_add(ref r, r, b); }
            z = r;
        }

        // ---- GT and pairings --------------------------------------------------
        public static void TMul(ref GT z, in GT a, in GT b) { C("AT"); mclBnGT_mul(ref z, a, b); }
        public static void TDiv(ref GT z, in GT a, in GT b) { C("AT"); GT i = default; mclBnGT_inv(ref i, b); mclBnGT_mul(ref z, a, i); } // inv = conjugate in GT
        public static void FE(ref GT z) { C("FE"); mclBn_finalExp(ref z, z); }
        public static void P(Lines l, in G2 q) { C("P"); Native.mclBn_precomputeG2(l.P, q); }
        public static void ML10(ref GT f, in G1 a, in G2 q) { C("ML(1,0)"); mclBn_millerLoop(ref f, a, q); }
        public static void ML01(ref GT f, in G1 a, Lines q) { C("ML(0,1)"); Native.mclBn_precomputedMillerLoop(ref f, a, q.P); }
        public static void ML02(ref GT f, in G1 a, Lines q, in G1 b, Lines r) { C("ML(0,2)"); Native.mclBn_precomputedMillerLoop2(ref f, a, q.P, b, r.P); }
        public static void ML11(ref GT f, in G1 a, in G2 q, in G1 b, Lines r) { C("ML(1,1)"); Native.mclBn_precomputedMillerLoop2mixed(ref f, a, q, b, r.P); }

        [ThreadStatic] static G1[] va; [ThreadStatic] static G2[] vq;
        static void Room() { va ??= new G1[32]; vq ??= new G2[32]; }
        public static void ML20(ref GT f, in G1 a, in G2 q, in G1 b, in G2 r)
        {
            C("ML(2,0)"); Room(); va[0] = a; vq[0] = q; va[1] = b; vq[1] = r; mclBn_millerLoopVec(ref f, va, vq, 2);
        }

        /// <summary>Two variable G2 points (q, r) and one fixed point given as point s and lines ls.</summary>
        public static void ML21(ref GT f, in G1 a, in G2 q, in G1 b, in G2 r, in G1 c, in G2 s, Lines ls) { C("ML(2,1)"); Raw21(Split21, ref f, a, q, b, r, c, s, ls); }
        public static void Raw21(Split how, ref GT f, in G1 a, in G2 q, in G1 b, in G2 r, in G1 c, in G2 s, Lines ls)
        {
            Room(); GT t = default;
            switch (how)
            {
                case Split.TwoPlusOne: va[0] = a; vq[0] = q; va[1] = b; vq[1] = r; mclBn_millerLoopVec(ref f, va, vq, 2); Native.mclBn_precomputedMillerLoop(ref t, c, ls.P); mclBnGT_mul(ref f, f, t); break;
                case Split.MixedPlusOne: Native.mclBn_precomputedMillerLoop2mixed(ref f, a, q, c, ls.P); mclBn_millerLoop(ref t, b, r); mclBnGT_mul(ref f, f, t); break;
                default: va[0] = a; vq[0] = q; va[1] = b; vq[1] = r; va[2] = c; vq[2] = s; mclBn_millerLoopVec(ref f, va, vq, 3); break;
            }
        }
        /// <summary>One variable G2 point q and two fixed points (points and lines).</summary>
        public static void ML12(ref GT f, in G1 a, in G2 q, in G1 b, in G2 r, Lines lr, in G1 c, in G2 s, Lines ls) { C("ML(1,2)"); Raw12(Split12, ref f, a, q, b, r, lr, c, s, ls); }
        public static void Raw12(Split how, ref GT f, in G1 a, in G2 q, in G1 b, in G2 r, Lines lr, in G1 c, in G2 s, Lines ls)
        {
            Room(); GT t = default;
            switch (how)
            {
                case Split.TwoPlusOne: Native.mclBn_precomputedMillerLoop2(ref f, b, lr.P, c, ls.P); mclBn_millerLoop(ref t, a, q); mclBnGT_mul(ref f, f, t); break;
                case Split.MixedPlusOne: Native.mclBn_precomputedMillerLoop2mixed(ref f, a, q, b, lr.P); Native.mclBn_precomputedMillerLoop(ref t, c, ls.P); mclBnGT_mul(ref f, f, t); break;
                default: va[0] = a; vq[0] = q; va[1] = b; vq[1] = r; va[2] = c; vq[2] = s; mclBn_millerLoopVec(ref f, va, vq, 3); break;
            }
        }
        /// <summary>n variable pairs plus one fixed pair, all in one loop (the fixed point is used as a point).</summary>
        public static void MLVec(ref GT f, G1[] a, G2[] q, int n) { C($"ML({n},0)"); mclBn_millerLoopVec(ref f, a, q, (ulong)n); }

        // ---- signatures -------------------------------------------------------
        public static void Sign(byte[] sig, byte[] m, int len, byte[] sk) { C("Sign"); Native.crypto_sign_detached(sig, null, m, (ulong)len, sk); }
        public static bool Verify(byte[] sig, byte[] m, int len, byte[] pk) { C("Vrfy"); return Native.crypto_sign_verify_detached(sig, m, (ulong)len, pk) == 0; }
        public static void SigKeyGen(byte[] pk, byte[] sk, byte[] seed) { C("SKG"); Native.crypto_sign_seed_keypair(pk, sk, seed); }

        // ---- (de)serialisation into preallocated buffers; G1 48, G2 96, GT 576, Zp 32 bytes -----
        public static void Ser(byte[] b, in G1 x) => mclBnG1_serialize(b, (ulong)b.Length, x);
        public static void Ser(byte[] b, in G2 x) => mclBnG2_serialize(b, (ulong)b.Length, x);
        public static void Ser(byte[] b, in GT x) => mclBnGT_serialize(b, (ulong)b.Length, x);
        public static void Ser(byte[] b, in Fr x) => mclBnFr_serialize(b, (ulong)b.Length, x);
        // Decompression and subgroup check (mclBn_verifyOrderG1/G2 are on).
        public static bool De(ref G1 x, byte[] b) => mclBnG1_deserialize(ref x, b, 48) == 48;
        public static bool De(ref G2 x, byte[] b) => mclBnG2_deserialize(ref x, b, 96) == 96;
        public static bool De(ref Fr x, byte[] b) => mclBnFr_deserialize(ref x, b, 32) == 32;
        // mcl does not check membership when it reads a GT element, so do it here for every scheme.
        public static bool De(ref GT x, byte[] b) => mclBnGT_deserialize(ref x, b, 576) == 576 && mclBnGT_isValid(x) == 1;
    }
}
