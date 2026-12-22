// E-17: Emura, Katsumata, Watanabe, TCS 900 (2022), Section 5.1, single KGC.
// Type-3 version after Ema et al., CANDARW 2021, Section III.
using System;
using static mcl.MCL;

namespace TbibeBench
{
    public sealed class Emura
    {
        readonly Params pp;
        public Fr x; public G1 Y1; public G2 Y2; public Table1 TY1; public Lines LY2; public SigKey ica;
        readonly Lines tmp = new();
        public Emura(Params p, SigKey ica) { pp = p; this.ica = ica; }

        public void KeyGen(in Fr x0) { x = x0; O.E1f(ref Y1, pp.Tg, x); O.E2f(ref Y2, pp.Tgh, x); }
        public void RebuildUserLevel1() => O.Tab1(TY1, Y1);
        public void Precompute() { TY1 = new Table1(Y1); LY2 = new Lines(Y2); }

        // u = H(ID) g1^y, sigma = Sign(u)
        public void IcaCert(Cert c, byte[] id, in Fr y)
        {
            G1 h = default, t = default; O.H1(ref h, id);
            c.td = y; O.E1f(ref t, pp.Tg, y); O.A1(ref c.u, h, t);
            O.Ser(c.ub, c.u); O.Sign(c.sig, c.ub, 48, ica.sk);
        }
        public bool VerifyCert(Cert c) => O.Verify(c.sig, c.ub, 48, ica.pk);
        public void IssueExp(ref G1 r, in G1 u) => O.E1(ref r, u, x);
        public bool IssueKey(ref G1 r, Cert c) { if (!VerifyCert(c)) return false; IssueExp(ref r, c.u); return true; }
        // sk = u^x Y1^{-y}
        public void ObtainKey(ref G1 sk, in G1 resp, in Fr y) { G1 t = default; O.E1f(ref t, TY1, y); O.S1(ref sk, resp, t); }
        // Optional, not in the original: e(sk, g2) = e(H(ID), Y2)
        public bool KeyCheck(in G1 sk, byte[] id) => IbeCore.KeyCheck(pp, sk, id, LY2);

        public void Encrypt(ref G2 c0, ref GT c1, byte[] id, in GT m, in Fr s) => IbeCore.Encrypt(pp, LY2, ref c0, ref c1, id, m, s);
        public void Decrypt(ref GT m, in G1 sk, in G2 c0, in GT c1) => IbeCore.Decrypt(ref m, sk, c0, c1);
    }

    /// <summary>Encryption, decryption and final-key check are the same algorithm in E-17 and TB-IBE.</summary>
    public static class IbeCore
    {
        public static void Encrypt(Params pp, Lines LY, ref G2 c1, ref GT c2, byte[] id, in GT m, in Fr r)
        {
            G1 h = default; GT k = default;
            O.H1(ref h, id); O.E1(ref h, h, r); O.E2f(ref c1, pp.Tgh, r);      // e(H(ID)^r, Y) = e(H(ID), Y)^r
            O.ML01(ref k, h, LY); O.FE(ref k); O.TMul(ref c2, m, k);
        }
        public static void Decrypt(ref GT m, in G1 sk, in G2 c1, in GT c2)
        {
            GT k = default; O.ML10(ref k, sk, c1); O.FE(ref k); O.TDiv(ref m, c2, k);
        }
        public static bool KeyCheck(Params pp, in G1 sk, byte[] id, Lines LY)
        {
            G1 h = default, ns = default; GT f = default; O.H1(ref h, id); mclBnG1_neg(ref ns, sk);
            O.ML02(ref f, ns, pp.Lgh, h, LY); O.FE(ref f); return f.IsOne();
        }
    }
}
