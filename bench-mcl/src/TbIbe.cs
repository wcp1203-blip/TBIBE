// TB-IBE exactly as in the paper: sec:construction with the element placement of sec:instantiation.
// G1: H(ID), u_i, mu_i, w_i, sk_ID.  G2: Y, v_i, C1.  GT: M, C2.
using System;
using static mcl.MCL;

namespace TbibeBench
{
    public sealed class TbIbe
    {
        public readonly Params pp; public readonly int n, k; public readonly SigKey ica;
        public G2 Y; public G2[] v; public G1[] w; public Fr[] SK; public Fr MSK;       // MSK is kept only for the tests
        public Lines LY; public Lines[] Lv; public Table1[] Tw;                            // level 1: LY.  level 2: Lv.  Tw is a separate option
        // scratch, allocated once
        readonly G1[] p1 = new G1[64]; readonly G2[] p2 = new G2[64]; readonly Fr[] e = new Fr[64], d = new Fr[32]; readonly Lines tmp = new();

        public TbIbe(Params pp, int n, int k, SigKey ica) { this.pp = pp; this.n = n; this.k = k; this.ica = ica; }

        public void Adopt(DkgKgc[] s)
        {
            Y = s[0].Y; v = new G2[n]; w = new G1[n]; SK = new Fr[n]; MSK = default;
            for (int i = 0; i < n; i++)
            {
                mclBnG2_normalize(ref v[i], s[i].v); mclBnG1_normalize(ref w[i], s[i].w); SK[i] = s[i].SK; mclBnFr_add(ref MSK, MSK, s[i].a[0]);
            }
            mclBnG2_normalize(ref Y, Y); LY = new Lines(Y);
            Lv = new Lines[n]; Tw = new Table1[n]; for (int i = 0; i < n; i++) { Lv[i] = new Lines(v[i]); Tw[i] = new Table1(w[i]); }
        }
        /// <summary>Per-KGC precomputation. Level 2 is the lines of every v_i; tables of every w_i are measured as a separate option.</summary>
        public void RebuildLevel2() { for (int i = 0; i < n; i++) O.P(Lv[i], v[i]); }
        public void RebuildTables() { for (int i = 0; i < n; i++) O.Tab1(Tw[i], w[i]); }

        // ---- ICA.Cert: H1 once, then u_i = H(ID) g1^{td_i} and a signature for every target KGC
        public void IcaCert(Cert[] c, int count, byte[] id, Fr[] td)
        {
            G1 h = default, t = default; O.H1(ref h, id);
            for (int a = 0; a < count; a++)
            {
                c[a].td = td[a]; O.E1f(ref t, pp.Tg, td[a]); O.A1(ref c[a].u, h, t);
                O.Ser(c[a].ub, c[a].u); O.Sign(c[a].sig, c[a].ub, 48, ica.sk);
            }
        }
        // ---- IssueKey
        public bool VerifyCert(Cert c) => O.Verify(c.sig, c.ub, 48, ica.pk);
        public void IssueExp(ref G1 mu, in G1 u, int i) => O.E1(ref mu, u, SK[i - 1]);
        public bool IssueKey(ref G1 mu, Cert c, int i) { if (!VerifyCert(c)) return false; IssueExp(ref mu, c.u, i); return true; }

        // ---- ObtainKey, share check e(mu_i, g2) = e(u_i, v_i)
        public bool CheckShare(in G1 mu, in G1 u, int i, int level)
        {
            G1 m = default; GT f = default; mclBnG1_neg(ref m, mu);
            if (level == 1) O.ML11(ref f, u, v[i - 1], m, pp.Lgh); else O.ML02(ref f, u, Lv[i - 1], m, pp.Lgh);
            O.FE(ref f); return f.IsOne();
        }
        public bool CheckShares(G1[] mu, G1[] u, int[] T, int level)
        { for (int a = 0; a < k; a++) if (!CheckShare(mu[a], u[a], T[a], level)) return false; return true; }

        // ---- combine: Delta_i and y_raw = prod mu_i^{Delta_i}
        public void Combine(ref G1 y, G1[] mu, int[] T)
        { Shamir.Lagrange(d, T, k); Array.Copy(mu, p1, k); O.M1(ref y, p1, d, k); }
        // ---- unblind (uses the Delta_i of the preceding Combine): D = prod w_i^{Delta_i td_i}, sk = y / D
        public void Unblind(ref G1 sk, in G1 y, Fr[] td, int[] T, bool tables)
        {
            G1 D = default;
            for (int a = 0; a < k; a++) O.ZMul(ref e[a], d[a], td[a]);
            if (!tables) { for (int a = 0; a < k; a++) p1[a] = w[T[a] - 1]; O.M1(ref D, p1, e, k); }
            else
            {
                G1 t = default; O.E1f(ref D, Tw[T[0] - 1], e[0]);
                for (int a = 1; a < k; a++) { O.E1f(ref t, Tw[T[a] - 1], e[a]); O.A1(ref D, D, t); }
            }
            O.S1(ref sk, y, D);
        }
        /// <summary>Same key as Combine followed by Unblind, computed as a single 2k-term multi-exponentiation.</summary>
        public void CombineUnblind(ref G1 sk, G1[] mu, Fr[] td, int[] T)
        {
            Shamir.Lagrange(d, T, k);
            for (int a = 0; a < k; a++)
            { p1[a] = mu[a]; e[a] = d[a]; p1[k + a] = w[T[a] - 1]; O.ZMul(ref e[k + a], d[a], td[a]); mclBnFr_neg(ref e[k + a], e[k + a]); }
            O.M1(ref sk, p1, e, 2 * k);
        }
        /// <summary>The whole of ObtainKey as the paper orders it; returns false for bottom.</summary>
        public bool ObtainKey(ref G1 sk, G1[] mu, bool[] answered, Cert[] c, int[] I, int level)
        {
            var T = new int[k]; var m = new G1[k]; var td = new Fr[k]; int q = 0;
            for (int a = 0; a < I.Length && q < k; a++)
                if (answered[a] && CheckShare(mu[a], c[a].u, I[a], level)) { T[q] = I[a]; m[q] = mu[a]; td[q++] = c[a].td; }
            if (q < k) return false;
            G1 y = default; Combine(ref y, m, T); Unblind(ref sk, y, td, T, false); return true;
        }

        // ---- dual commitment e(w_i, g2) = e(g1, v_i)
        public bool Binding(int i, int level)
        {
            G1 m = default; GT f = default; mclBnG1_neg(ref m, w[i - 1]);
            if (level == 1) O.ML11(ref f, pp.g, v[i - 1], m, pp.Lgh); else O.ML02(ref f, pp.g, Lv[i - 1], m, pp.Lgh);
            O.FE(ref f); return f.IsOne();
        }
        public bool Binding5a(int[] T, int level) { for (int a = 0; a < k; a++) if (!Binding(T[a], level)) return false; return true; }
        public bool Binding5b() { for (int i = 1; i <= n; i++) if (!Binding(i, 1)) return false; return true; }
        /// <summary>5c: the one-off alternative to 5b, one random linear combination of all n checks; error probability at most 2^-128.</summary>
        public bool Binding5c(Fr[] rho) { Array.Copy(w, p1, n); Array.Copy(v, p2, n); return BindingBatch(rho, n); }
        /// <summary>5a in one batch: the k commitments used in this retrieval.</summary>
        public bool Binding5aBatch(int[] T, Fr[] rho) { for (int a = 0; a < k; a++) { p1[a] = w[T[a] - 1]; p2[a] = v[T[a] - 1]; } return BindingBatch(rho, k); }
        bool BindingBatch(Fr[] rho, int m)
        {
            G1 W = default; G2 V = default; GT f = default;
            O.M1s(ref W, p1, rho, m); O.M2s(ref V, p2, rho, m);
            mclBnG1_neg(ref W, W); O.ML11(ref f, pp.g, V, W, pp.Lgh); O.FE(ref f); return f.IsOne();
        }
        /// <summary>Level 1, share check and 5a together: the lines of v_i are computed once and used twice.</summary>
        public bool CheckSharesAndBinding(G1[] mu, G1[] u, int[] T)
        {
            G1 m = default; GT f = default;
            for (int a = 0; a < k; a++)
            {
                O.P(tmp, v[T[a] - 1]);
                mclBnG1_neg(ref m, w[T[a] - 1]); O.ML02(ref f, pp.g, tmp, m, pp.Lgh); O.FE(ref f); if (!f.IsOne()) return false;
                mclBnG1_neg(ref m, mu[a]); O.ML02(ref f, u[a], tmp, m, pp.Lgh); O.FE(ref f); if (!f.IsOne()) return false;
            }
            return true;
        }

        // ---- supplementary measurements; they are not part of the scheme
        /// <summary>Batch share check: e(prod mu_i^{rho_i}, g2) = prod e(u_i^{rho_i}, v_i).</summary>
        public bool BatchShares(G1[] mu, G1[] u, int[] T, Fr[] rho, int level)
        {
            G1 m = default; GT f = default, t = default;
            Array.Copy(mu, p1, k); O.M1s(ref m, p1, rho, k); mclBnG1_neg(ref m, m);
            for (int a = 0; a < k; a++) O.E1s(ref p1[a], u[a], rho[a]);
            if (level == 1) { for (int a = 0; a < k; a++) p2[a] = v[T[a] - 1]; p1[k] = m; p2[k] = pp.gh; O.MLVec(ref f, p1, p2, k + 1); }
            else
            {
                O.ML02(ref f, m, pp.Lgh, p1[0], Lv[T[0] - 1]); int a = 1;
                for (; a + 1 < k; a += 2) { O.ML02(ref t, p1[a], Lv[T[a] - 1], p1[a + 1], Lv[T[a + 1] - 1]); O.TMul(ref f, f, t); }
                if (a < k) { O.ML01(ref t, p1[a], Lv[T[a] - 1]); O.TMul(ref f, f, t); }
            }
            O.FE(ref f); return f.IsOne();
        }
        /// <summary>Check of the final key, e(sk, g2) = e(H(ID), Y), used by "combine first, then check".</summary>
        public bool FinalCheck(in G1 sk, byte[] id) => IbeCore.KeyCheck(pp, sk, id, LY);

        public void Encrypt(ref G2 c1, ref GT c2, byte[] id, in GT m, in Fr r) => IbeCore.Encrypt(pp, LY, ref c1, ref c2, id, m, r);
        public void Decrypt(ref GT m, in G1 sk, in G2 c1, in GT c2) => IbeCore.Decrypt(ref m, sk, c1, c2);
    }
}
