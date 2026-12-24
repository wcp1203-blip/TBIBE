// BBH: Boneh, Boyen, Halevi, CT-RSA 2006, Section 3 (threshold IBE, trusted dealer),
// in the four valid Type-3 placements. F = g1^ID h1; "hat" marks the G2 copy.
//        g2',SK_i,w0   w1   u_i   B = g^s   C = F^s
//   A        G1        G2   G2      G2        G1
//   B        G2        G1   G1      G1        G2
//   C        G2        G2   G1      G1        G1
//   D        G1        G1   G2      G2        G2
using System;
using System.Security.Cryptography;
using static mcl.MCL;

namespace TbibeBench
{
    /// <summary>A key or key share (w0, w1); only the fields of the active placement are used.</summary>
    public struct BbhKey { public G1 w0_1, w1_1; public G2 w0_2, w1_2; }
    /// <summary>Ciphertext (A, B, C).</summary>
    public struct BbhCt { public GT A; public G1 B1, C1; public G2 B2, C2; }

    public sealed class Bbh
    {
        public readonly Params pp; public readonly char cfg; public readonly int n, k;
        public readonly bool W0in1, W1in1, Uin1, Bin1, Cin1;
        // public parameters (both copies of g1, h1 where the placement needs them)
        public G1 g1, h1, q1; public G2 g1h, h1h, q2;           // q1 or q2 is the element g2 of the original scheme
        public G1[] u1; public G2[] u2; public GT K;            // K = e(g1, g2)
        // server keys SK_i = g2^{f(i)}
        public G1[] S1; public G2[] S2; public Fr MSK;
        // level 1: tables of g1, h1, K and lines of q2.  level 2: e(g2, u_i)
        Table1 Tg1, Th1; Table2 Tg1h, Th1h; TableT TK; Lines Lq; public GT[] Eu;
        readonly G1[] p1 = new G1[32]; readonly G2[] p2 = new G2[32]; readonly Fr[] d = new Fr[32];
        readonly Lines l0 = new(), l1 = new(), l2 = new(), lF = new();
        G1 F1; G2 F2;                                            // F for the current identity (user side)

        public Bbh(Params pp, char cfg, int n, int k)
        {
            this.pp = pp; this.cfg = cfg; this.n = n; this.k = k;
            W0in1 = cfg is 'A' or 'D'; W1in1 = cfg is 'B' or 'D'; Uin1 = cfg is 'B' or 'C'; Bin1 = Uin1; Cin1 = cfg is 'A' or 'C';
            u1 = new G1[n]; u2 = new G2[n]; S1 = new G1[n]; S2 = new G2[n]; Eu = new GT[n];
        }
        bool H1in1 => cfg != 'B'; bool H1in2 => cfg != 'A';

        /// <summary>Trusted dealer, with exactly the outputs of Setup in the original: g1, g2, h1, SK_i and u_i. a: polynomial with a[0] = alpha; beta, gamma: exponents of g2 and h1.</summary>
        public void Setup(Fr[] a, in Fr beta, in Fr gamma)
        {
            MSK = a[0]; Fr s = default;
            O.E1f(ref g1, pp.Tg, a[0]); O.E2f(ref g1h, pp.Tgh, a[0]);
            if (H1in1) O.E1f(ref h1, pp.Tg, gamma);
            if (H1in2) O.E2f(ref h1h, pp.Tgh, gamma);
            if (W0in1) O.E1f(ref q1, pp.Tg, beta); else O.E2f(ref q2, pp.Tgh, beta);
            for (int i = 0; i < n; i++)
            {
                Shamir.Eval(ref s, a, k, i + 1);
                if (W0in1) O.E1(ref S1[i], q1, s); else O.E2(ref S2[i], q2, s);
                if (Uin1) O.E1f(ref u1[i], pp.Tg, s); else O.E2f(ref u2[i], pp.Tgh, s);
            }
        }
        /// <summary>e(g1, g2) for encryption. Not an output of Setup in the original; who encrypts computes it once from the public parameters.</summary>
        public void ComputeK() { if (W0in1) O.ML10(ref K, q1, g1h); else O.ML10(ref K, g1, q2); O.FE(ref K); }
        /// <summary>Public values as every party holds them: affine points, tables, lines.</summary>
        public void Precompute()
        {
            mclBnG1_normalize(ref g1, g1); mclBnG2_normalize(ref g1h, g1h);
            if (H1in1) mclBnG1_normalize(ref h1, h1); if (H1in2) mclBnG2_normalize(ref h1h, h1h);
            if (W0in1) mclBnG1_normalize(ref q1, q1); else { mclBnG2_normalize(ref q2, q2); Lq = new Lines(q2); }
            for (int i = 0; i < n; i++)
            {
                if (Uin1) mclBnG1_normalize(ref u1[i], u1[i]); else mclBnG2_normalize(ref u2[i], u2[i]);
                if (W0in1) mclBnG1_normalize(ref S1[i], S1[i]); else mclBnG2_normalize(ref S2[i], S2[i]);
            }
            if (H1in1) { Tg1 = new Table1(g1); Th1 = new Table1(h1); }
            if (H1in2) { Tg1h = new Table2(g1h); Th1h = new Table2(h1h); }
            ComputeK(); TK = new TableT(K); RebuildLevel2();
        }
        /// <summary>Level 2: e(g2, u_i) for every server.</summary>
        public void RebuildLevel2()
        { for (int i = 0; i < n; i++) { if (Uin1) O.ML01(ref Eu[i], u1[i], Lq); else O.ML10(ref Eu[i], q1, u2[i]); O.FE(ref Eu[i]); } }

        /// <summary>What the user side needs at level 1 beyond the lines of the generator: the table for F and, in B and C, the lines of g2.</summary>
        public void RebuildUserLevel1() { if (W1in1) O.Tab2(Tg1h, g1h); else O.Tab1(Tg1, g1); if (!W0in1) O.P(Lq, q2); }
        /// <summary>The dealer sends SK_i to every server, which reads it with the subgroup check.</summary>
        public bool DeliverKeys()
        { bool ok = true; for (int i = 0; i < n; i++) if (W0in1) { O.Ser(kb1, S1[i]); ok &= O.De(ref r1, kb1); } else { O.Ser(kb2, S2[i]); ok &= O.De(ref r2, kb2); } return ok; }
        readonly byte[] kb1 = new byte[48], kb2 = new byte[96]; G1 r1; G2 r2;

        /// <summary>Arbitrary identity string to Zp with SHA-256 (as in Section 5 of the original).</summary>
        public static unsafe void HashId(ref Fr x, byte[] id)
        { byte* h = stackalloc byte[32]; SHA256.HashData(id, new Span<byte>(h, 32)); Native.mclBnFr_setBigEndianMod(ref x, h, 32); }

        // F^r = g1^{r ID} h1^r with the two fixed-base tables
        void PowF1(ref G1 z, in Fr id, in Fr r) { Fr t = default; G1 a = default; O.ZMul(ref t, r, id); O.E1f(ref z, Tg1, t); O.E1f(ref a, Th1, r); O.A1(ref z, z, a); }
        void PowF2(ref G2 z, in Fr id, in Fr r) { Fr t = default; G2 a = default; O.ZMul(ref t, r, id); O.E2f(ref z, Tg1h, t); O.E2f(ref a, Th1h, r); O.A2(ref z, z, a); }

        // ---- server: w0 = SK_i F^r, w1 = g^r
        public void Issue(ref BbhKey s, int i, byte[] id, in Fr r)
        {
            Fr h = default; HashId(ref h, id);
            if (W0in1) { PowF1(ref s.w0_1, h, r); O.A1(ref s.w0_1, s.w0_1, S1[i - 1]); } else { PowF2(ref s.w0_2, h, r); O.A2(ref s.w0_2, s.w0_2, S2[i - 1]); }
            if (W1in1) O.E1f(ref s.w1_1, pp.Tg, r); else O.E2f(ref s.w1_2, pp.Tgh, r);
        }

        // ---- user: F in affine form, once per identity (configurations B and D also need its lines)
        void MakeF1(in Fr h) { O.E1f(ref F1, Tg1, h); O.A1(ref F1, F1, h1); O.Norm1(ref F1); }
        void MakeF2(in Fr h, bool lines) { O.E2f(ref F2, Tg1h, h); O.A2(ref F2, F2, h1h); O.Norm2(ref F2); if (lines) O.P(lF, F2); }
        public void PrepareF(byte[] id, bool lines = true)
        { Fr h = default; HashId(ref h, id); if (!W1in1) MakeF1(h); else MakeF2(h, lines); }

        // ---- share check e(w0, g) = e(g2, u_i) e(F, w1)
        public bool CheckShare(in BbhKey s, int i, int level)
        {
            GT f = default; G1 m = default, ng = default;
            switch (cfg)
            {
                case 'A':
                    mclBnG1_neg(ref m, s.w0_1);
                    if (level == 1) { O.ML21(ref f, q1, u2[i - 1], F1, s.w1_2, m, pp.gh, pp.Lgh); O.FE(ref f); return f.IsOne(); }
                    mclBnG1_neg(ref ng, F1); O.ML11(ref f, ng, s.w1_2, s.w0_1, pp.Lgh); break;
                case 'B':
                    if (level == 1) { mclBnG1_neg(ref ng, pp.g); O.ML12(ref f, ng, s.w0_2, u1[i - 1], q2, Lq, s.w1_1, F2, lF); O.FE(ref f); return f.IsOne(); }
                    mclBnG1_neg(ref m, s.w1_1); O.ML11(ref f, pp.g, s.w0_2, m, lF); break;
                case 'C':
                    if (level == 1) { mclBnG1_neg(ref ng, pp.g); O.ML21(ref f, ng, s.w0_2, F1, s.w1_2, u1[i - 1], q2, Lq); O.FE(ref f); return f.IsOne(); }
                    mclBnG1_neg(ref m, F1); O.ML20(ref f, pp.g, s.w0_2, m, s.w1_2); break;
                default:
                    if (level == 1) { mclBnG1_neg(ref m, s.w0_1); O.ML12(ref f, q1, u2[i - 1], m, pp.gh, pp.Lgh, s.w1_1, F2, lF); O.FE(ref f); return f.IsOne(); }
                    mclBnG1_neg(ref m, s.w1_1); O.ML02(ref f, s.w0_1, pp.Lgh, m, lF); break;
            }
            O.FE(ref f); return f.Equals(Eu[i - 1]);
        }
        /// <summary>Checks k shares; PrepareF must have been called for this identity.</summary>
        public bool CheckShares(BbhKey[] s, int[] T, int level)
        { for (int a = 0; a < k; a++) if (!CheckShare(s[a], T[a], level)) return false; return true; }

        // ---- combine: component-wise interpolation
        public void Combine(ref BbhKey r, BbhKey[] s, int[] T)
        {
            Shamir.Lagrange(d, T, k); Msm(ref r, s, d, false);
        }
        void Msm(ref BbhKey r, BbhKey[] s, Fr[] c, bool shortExp)
        {
            if (W0in1) { for (int a = 0; a < k; a++) p1[a] = s[a].w0_1; if (shortExp) O.M1s(ref r.w0_1, p1, c, k); else O.M1(ref r.w0_1, p1, c, k); } else { for (int a = 0; a < k; a++) p2[a] = s[a].w0_2; if (shortExp) O.M2s(ref r.w0_2, p2, c, k); else O.M2(ref r.w0_2, p2, c, k); }
            if (W1in1) { for (int a = 0; a < k; a++) p1[a] = s[a].w1_1; if (shortExp) O.M1s(ref r.w1_1, p1, c, k); else O.M1(ref r.w1_1, p1, c, k); } else { for (int a = 0; a < k; a++) p2[a] = s[a].w1_2; if (shortExp) O.M2s(ref r.w1_2, p2, c, k); else O.M2(ref r.w1_2, p2, c, k); }
        }

        // ---- supplementary: batch share check; check of the combined key only (F prepared without lines)
        public bool BatchShares(BbhKey[] s, int[] T, Fr[] rho)
        {
            BbhKey w = default; G1 U1 = default, m = default; G2 U2 = default; GT f = default; Msm(ref w, s, rho, true);
            if (Uin1) { for (int a = 0; a < k; a++) p1[a] = u1[T[a] - 1]; O.M1s(ref U1, p1, rho, k); } else { for (int a = 0; a < k; a++) p2[a] = u2[T[a] - 1]; O.M2s(ref U2, p2, rho, k); }
            switch (cfg)
            {
                case 'A': mclBnG1_neg(ref m, w.w0_1); O.ML21(ref f, q1, U2, F1, w.w1_2, m, pp.gh, pp.Lgh); break;
                case 'B': mclBnG1_neg(ref m, pp.g); O.ML21(ref f, m, w.w0_2, w.w1_1, F2, U1, q2, Lq); break;
                case 'C': mclBnG1_neg(ref m, pp.g); O.ML21(ref f, m, w.w0_2, F1, w.w1_2, U1, q2, Lq); break;
                default: mclBnG1_neg(ref m, w.w0_1); O.ML21(ref f, q1, U2, w.w1_1, F2, m, pp.gh, pp.Lgh); break;
            }
            O.FE(ref f); return f.IsOne();
        }
        /// <summary>e(w0, g) / e(F, w1) = e(g1, g2) for the combined key.</summary>
        public bool FinalCheck(in BbhKey s)
        {
            GT f = default; G1 m = default;
            switch (cfg)
            {
                case 'A': mclBnG1_neg(ref m, F1); O.ML11(ref f, m, s.w1_2, s.w0_1, pp.Lgh); break;
                case 'B': mclBnG1_neg(ref m, s.w1_1); O.ML20(ref f, pp.g, s.w0_2, m, F2); break;
                case 'C': mclBnG1_neg(ref m, F1); O.ML20(ref f, pp.g, s.w0_2, m, s.w1_2); break;
                default: mclBnG1_neg(ref m, s.w1_1); O.ML11(ref f, m, F2, s.w0_1, pp.Lgh); break;
            }
            O.FE(ref f); return f.Equals(K);
        }

        // ---- Encrypt: A = M e(g1,g2)^s, B = g^s, C = g1^{s ID} h1^s
        public void Encrypt(ref BbhCt c, byte[] id, in GT m, in Fr s)
        {
            Fr h = default; GT t = default; HashId(ref h, id);
            O.ETf(ref t, TK, s); O.TMul(ref c.A, m, t);
            if (Bin1) O.E1f(ref c.B1, pp.Tg, s); else O.E2f(ref c.B2, pp.Tgh, s);
            if (Cin1) PowF1(ref c.C1, h, s); else PowF2(ref c.C2, h, s);
        }

        // ---- Decrypt as in the original: ciphertext check, key check, then A e(C, w1) / e(w0, B)
        public bool DecryptFull(ref GT m, in BbhKey s, byte[] id, in BbhCt c)
        {
            Fr h = default; HashId(ref h, id); GT f = default; G1 x = default, y = default;
            if (cfg != 'B') MakeF1(h);
            if (cfg != 'A') MakeF2(h, cfg == 'B');
            switch (cfg)
            {
                case 'A':
                    O.P(l0, c.B2); O.P(l1, s.w1_2);
                    mclBnG1_neg(ref x, c.C1); O.ML02(ref f, F1, l0, x, pp.Lgh); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref x, F1); O.ML02(ref f, s.w0_1, pp.Lgh, x, l1); O.FE(ref f); if (!f.Equals(K)) return false;
                    mclBnG1_neg(ref y, s.w0_1); O.ML02(ref f, c.C1, l1, y, l0); break;
                case 'B':
                    O.P(l0, c.C2); O.P(l1, s.w0_2);
                    mclBnG1_neg(ref x, pp.g); O.ML02(ref f, c.B1, lF, x, l0); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref x, s.w1_1); O.ML02(ref f, pp.g, l1, x, lF); O.FE(ref f); if (!f.Equals(K)) return false;
                    mclBnG1_neg(ref y, c.B1); O.ML02(ref f, s.w1_1, l0, y, l1); break;
                case 'C':
                    O.P(l0, s.w0_2); O.P(l1, s.w1_2);
                    mclBnG1_neg(ref x, c.C1); O.ML11(ref f, c.B1, F2, x, pp.Lgh); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref x, F1); O.ML02(ref f, pp.g, l0, x, l1); O.FE(ref f); if (!f.Equals(K)) return false;
                    mclBnG1_neg(ref y, c.B1); O.ML02(ref f, c.C1, l1, y, l0); break;
                default:
                    O.P(l0, c.B2); O.P(l1, c.C2);
                    mclBnG1_neg(ref x, pp.g); O.ML02(ref f, F1, l0, x, l1); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref x, s.w1_1); O.ML11(ref f, x, F2, s.w0_1, pp.Lgh); O.FE(ref f); if (!f.Equals(K)) return false;
                    mclBnG1_neg(ref y, s.w0_1); O.ML02(ref f, s.w1_1, l1, y, l0); break;
            }
            O.FE(ref f); O.TMul(ref m, c.A, f); return true;
        }
        /// <summary>Ciphertext check only; the key is assumed to have been checked once when it was obtained.</summary>
        public bool DecryptCtCheck(ref GT m, in BbhKey s, byte[] id, in BbhCt c)
        {
            Fr h = default; HashId(ref h, id); GT f = default; G1 x = default, y = default;
            if (cfg is 'A' or 'D') MakeF1(h); else MakeF2(h, false);
            switch (cfg)
            {
                case 'A':
                    O.P(l0, c.B2); mclBnG1_neg(ref x, c.C1); O.ML02(ref f, F1, l0, x, pp.Lgh); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref y, s.w0_1); O.ML11(ref f, c.C1, s.w1_2, y, l0); break;
                case 'B':
                    O.P(l0, c.C2); mclBnG1_neg(ref x, pp.g); O.ML11(ref f, c.B1, F2, x, l0); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref y, c.B1); O.ML11(ref f, y, s.w0_2, s.w1_1, l0); break;
                case 'C':
                    mclBnG1_neg(ref x, c.C1); O.ML11(ref f, c.B1, F2, x, pp.Lgh); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref y, c.B1); O.ML20(ref f, c.C1, s.w1_2, y, s.w0_2); break;
                default:
                    O.P(l0, c.B2); O.P(l1, c.C2); mclBnG1_neg(ref x, pp.g); O.ML02(ref f, F1, l0, x, l1); O.FE(ref f); if (!f.IsOne()) return false;
                    mclBnG1_neg(ref y, s.w0_1); O.ML02(ref f, s.w1_1, l1, y, l0); break;
            }
            O.FE(ref f); O.TMul(ref m, c.A, f); return true;
        }
        /// <summary>No checks: A e(C, w1) / e(w0, B).</summary>
        public void DecryptPlain(ref GT m, in BbhKey s, in BbhCt c)
        {
            GT f = default; G1 y = default;
            switch (cfg)
            {
                case 'A': mclBnG1_neg(ref y, s.w0_1); O.ML20(ref f, c.C1, s.w1_2, y, c.B2); break;
                case 'B': mclBnG1_neg(ref y, c.B1); O.ML20(ref f, s.w1_1, c.C2, y, s.w0_2); break;
                case 'C': mclBnG1_neg(ref y, c.B1); O.ML20(ref f, c.C1, s.w1_2, y, s.w0_2); break;
                default: mclBnG1_neg(ref y, s.w0_1); O.ML20(ref f, s.w1_1, c.C2, y, c.B2); break;
            }
            O.FE(ref f); O.TMul(ref m, c.A, f);
        }

        /// <summary>
        /// Consistency of the G1 and G2 copies of g1 and h1: e(g1, g) = e(g, g1^), and the same for h1.
        /// Needed only where both copies are published. One-time cost, comparable to 5b of TB-IBE.
        /// </summary>
        public bool CopiesConsistent()
        {
            if (!Copy(g1, g1h)) return false; return !(H1in1 && H1in2) || Copy(h1, h1h);
        }
        bool Copy(in G1 a, in G2 b)
        { G1 m = default; GT f = default; mclBnG1_neg(ref m, a); O.ML11(ref f, pp.g, b, m, pp.Lgh); O.FE(ref f); return f.IsOne(); }

        // ---- sizes on the wire
        public static int KeyBytes(char c) => c switch { 'C' => 192, 'D' => 96, _ => 144 };
    }

    /// <summary>
    /// Our extension, not in the BBH paper: dealer-free set-up of placements C and D with the DKG of TB-IBE.
    /// Commitments lie in the group of u_i. Each KGC also contributes (g1^gamma_i, g2^gamma_i) to h1 and
    /// the copy of its g1 contribution in the other group. All KGCs run the set-up as specified.
    /// </summary>
    public sealed class BbhDkgKgc
    {
        public readonly char cfg; readonly int n, k, id; public readonly Fr[] a, outShare, inShare; public Fr gamma, SKexp;
        public readonly G1[] A1; public readonly G2[] A2; public G1 copy1, h1, g1sum, h1sum, S1, q1, u1; public G2 copy2, h2, g2sum, h2sum, S2, q2, u2;
        bool C => cfg == 'C';
        /// <summary>Per sender, beside the commitments: the copy of g1^{a_0} in the other group and (g1^gamma, g2^gamma).</summary>
        struct Common { public G1 copy1, h1; public G2 copy2, h2; }
        public readonly G1[][] R1; public readonly G2[][] R2; readonly Common[] X; readonly byte[][] Ab, sb; readonly byte[] cb, h1b = new byte[48], h2b = new byte[96];
        static readonly byte[] G2Label = System.Text.Encoding.ASCII.GetBytes("BBH g2");
        public BbhDkgKgc(char cfg, int n, int k, int id) { this.cfg = cfg; this.n = n; this.k = k; this.id = id; a = new Fr[k]; outShare = new Fr[n]; inShare = new Fr[n]; A1 = new G1[k]; A2 = new G2[k];
            R1 = new G1[n][]; R2 = new G2[n][]; X = new Common[n]; for (int j = 0; j < n; j++) { R1[j] = new G1[k]; R2[j] = new G2[k]; } Ab = Wire.Buf(k, C ? 48 : 96); cb = new byte[C ? 96 : 48]; sb = Wire.Buf(n, 32); }
        public void Commit(Params pp)
        {
            for (int l = 0; l < k; l++) if (C) O.E1f(ref A1[l], pp.Tg, a[l]); else O.E2f(ref A2[l], pp.Tgh, a[l]);
            if (C) O.E2f(ref copy2, pp.Tgh, a[0]); else O.E1f(ref copy1, pp.Tg, a[0]);
            O.E1f(ref h1, pp.Tg, gamma); O.E2f(ref h2, pp.Tgh, gamma);
        }
        public void Shares() { for (int i = 1; i <= n; i++) Shamir.Eval(ref outShare[i - 1], a, k, i); }
        public void Serialize()
        {
            for (int l = 0; l < k; l++) if (C) O.Ser(Ab[l], A1[l]); else O.Ser(Ab[l], A2[l]);
            if (C) O.Ser(cb, copy2); else O.Ser(cb, copy1); O.Ser(h1b, h1); O.Ser(h2b, h2); for (int i = 0; i < n; i++) if (i != id - 1) O.Ser(sb[i], outShare[i]);
        }
        public bool Receive(BbhDkgKgc[] all)
        {
            bool ok = true;
            for (int j = 0; j < n; j++)
            {
                if (j == id - 1) { Array.Copy(A1, R1[j], k); Array.Copy(A2, R2[j], k); X[j] = new Common { copy1 = copy1, copy2 = copy2, h1 = h1, h2 = h2 }; inShare[j] = outShare[j]; continue; }
                var o = all[j]; for (int l = 0; l < k; l++) ok &= C ? O.De(ref R1[j][l], o.Ab[l]) : O.De(ref R2[j][l], o.Ab[l]);
                ok &= C ? O.De(ref X[j].copy2, o.cb) : O.De(ref X[j].copy1, o.cb); ok &= O.De(ref X[j].h1, o.h1b) & O.De(ref X[j].h2, o.h2b) & O.De(ref inShare[j], o.sb[id - 1]);
            }
            return ok;
        }
        public bool VerifyShares(Params pp)
        {
            G1 l1 = default, r1 = default; G2 l2 = default, r2 = default;
            for (int j = 0; j < n; j++)
            {
                if (j == id - 1) continue;
                if (C)
                {
                    O.E1f(ref l1, pp.Tg, inShare[j]); r1 = R1[j][k - 1];
                    for (int q = k - 2; q >= 0; q--) { O.Small1(ref r1, r1, id); O.A1(ref r1, r1, R1[j][q]); }
                    if (mclBnG1_isEqual(l1, r1) != 1) return false;
                }
                else
                {
                    O.E2f(ref l2, pp.Tgh, inShare[j]); r2 = R2[j][k - 1];
                    for (int q = k - 2; q >= 0; q--) { O.Small2(ref r2, r2, id); O.A2(ref r2, r2, R2[j][q]); }
                    if (mclBnG2_isEqual(l2, r2) != 1) return false;
                }
            }
            return true;
        }
        public void Publish(Params pp)
        {
            SKexp = inShare[0]; g1sum = C ? R1[0][0] : X[0].copy1; g2sum = C ? X[0].copy2 : R2[0][0]; h1sum = X[0].h1; h2sum = X[0].h2;
            for (int j = 1; j < n; j++)
            {
                mclBnFr_add(ref SKexp, SKexp, inShare[j]);
                O.A1(ref g1sum, g1sum, C ? R1[j][0] : X[j].copy1); O.A2(ref g2sum, g2sum, C ? X[j].copy2 : R2[j][0]);
                O.A1(ref h1sum, h1sum, X[j].h1); O.A2(ref h2sum, h2sum, X[j].h2);
            }
            if (C) { O.E1f(ref u1, pp.Tg, SKexp); O.H2(ref q2, G2Label); O.E2(ref S2, q2, SKexp); }
            else { O.E2f(ref u2, pp.Tgh, SKexp); O.H1(ref q1, G2Label); O.E1(ref S1, q1, SKexp); }
        }
        public static BbhDkgKgc[] Create(char cfg, int n, int k, Rng r)
        { var s = new BbhDkgKgc[n]; for (int i = 0; i < n; i++) s[i] = new BbhDkgKgc(cfg, n, k, i + 1); Refresh(s, r); return s; }
        public static void Refresh(BbhDkgKgc[] s, Rng r) { foreach (var x in s) { x.gamma = r.Zp(); for (int l = 0; l < x.k; l++) x.a[l] = r.Zp(); } }
        public static void Deliver(BbhDkgKgc[] s) { foreach (var x in s) x.Serialize(); foreach (var x in s) if (!x.Receive(s)) throw new Exception("DKG message"); }
        public static Bbh Adopt(Params pp, BbhDkgKgc[] s)
        {
            var b = new Bbh(pp, s[0].cfg, s[0].n, s[0].k) { g1 = s[0].g1sum, g1h = s[0].g2sum, h1 = s[0].h1sum, h1h = s[0].h2sum, q1 = s[0].q1, q2 = s[0].q2 };
            for (int i = 0; i < s.Length; i++) { b.u1[i] = s[i].u1; b.u2[i] = s[i].u2; b.S1[i] = s[i].S1; b.S2[i] = s[i].S2; mclBnFr_add(ref b.MSK, b.MSK, s[i].a[0]); }
            b.Precompute(); return b;
        }
    }
}
