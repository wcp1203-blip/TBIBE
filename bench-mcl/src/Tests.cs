using System;
using System.Collections.Generic;
using static mcl.MCL;

namespace TbibeBench
{
    /// <summary>Correctness and rejection tests. Timing starts only when all of them pass.</summary>
    public sealed class Tests
    {
        int pass, fail; readonly List<string> failed = new();
        void Ok(bool c, string name) { if (c) pass++; else { fail++; failed.Add(name); } }
        static G1 Mul(in G1 a, in Fr e) { G1 r = default; mclBnG1_mul(ref r, a, e); return r; }
        static G2 Mul(in G2 a, in Fr e) { G2 r = default; mclBnG2_mul(ref r, a, e); return r; }
        static G1 Plus(in G1 a, in G1 b) { G1 r = default; mclBnG1_add(ref r, a, b); return r; }
        static G2 Plus(in G2 a, in G2 b) { G2 r = default; mclBnG2_add(ref r, a, b); return r; }
        static GT E(in G1 a, in G2 b) { GT r = default; mclBn_pairing(ref r, a, b); return r; }
        static GT Pow(in GT a, in Fr e) { GT r = default; mclBnGT_pow(ref r, a, e); return r; }
        static GT Times(in GT a, in GT b) { GT r = default; mclBnGT_mul(ref r, a, b); return r; }
        static byte[] Hex(string s) => Convert.FromHexString(s);
        static readonly byte[] SeedA = Hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");

        public static int RunAll(Params pp, SigKey ica, Fixture[] fx, Emura e17, string seed)
        {
            var t = new Tests(); t.Vectors(); t.Primitives(pp, new Rng(seed + "/prim")); t.E17(pp, e17, fx[0], new Rng(seed + "/e17"));
            foreach (var f in fx) { var r = new Rng($"{seed}/tests/{f.n}/{f.k}"); t.Tb(pp, f, r); t.Dkg(pp, f, r); for (int c = 0; c < 4; c++) t.BbhAll(pp, f, c, r); t.BbhDealerFree(pp, f, r); }
            Console.WriteLine($"tests: {t.pass} passed, {t.fail} failed"); foreach (var s in t.failed) Console.WriteLine("  FAILED " + s);
            return t.fail;
        }

        void Vectors()
        {
            // RFC 9380 J.9.1 and J.10.1, empty message and "abc"
            G1 a = default; G2 b = default;
            G1setDst("QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_"); G2setDst("QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_");
            mclBnG1_hashAndMapTo(ref a, new byte[0], 0);
            Ok(a.GetStr(16) == "1 52926add2207b76ca4fa57a8734416c8dc95e24501772c814278700eed6d1e4e8cf62d9c09db0fac349612b759e79a1 8ba738453bfed09cb546dbb0783dbb3a5f1f566ed67bb6be0e8c67e2e81a4cc68ee29813bb7994998f3eae0c9c6a265", "RFC 9380 G1 empty message");
            var abc = System.Text.Encoding.ASCII.GetBytes("abc"); mclBnG1_hashAndMapTo(ref a, abc, 3);
            Ok(a.GetStr(16).StartsWith("1 3567bc5ef9c690c2ab2ecdf6a96ef1c139cc0b2f284dca0a9a7943388a49a3aee664ba5379a7655d3c68900be2f6903 "), "RFC 9380 G1 abc");
            mclBnG2_hashAndMapTo(ref b, new byte[0], 0);
            Ok(b.GetStr(16).StartsWith("1 141ebfbdca40eb85b87142e130ab689c673cf60f1a3e98d69335266f30d9b8d4ac44c1038e9dcdd5393faf5c41fb78a 5cb8437535e20ecffaef7752baddf98034139c38452458baeefab379ba13dff5bf5dd71b72418717047f5b0f37da03d "), "RFC 9380 G2 empty message");
            G1setDst(Params.DstG1); G2setDst(Params.DstG2);
            // RFC 8032, 7.1, test 1
            var k = new SigKey(SeedA); var s = new byte[64]; O.Sign(s, new byte[1], 0, k.sk);
            Ok(Convert.ToHexString(k.pk).ToLowerInvariant() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "RFC 8032 public key");
            Ok(Convert.ToHexString(s).ToLowerInvariant() == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", "RFC 8032 signature");
        }

        void Primitives(Params pp, Rng r)
        {
            Ok(pp.g.IsValid() && pp.gh.IsValid(), "generators in the prime-order subgroups");
            Fr zero = default, one = Shamir.Int(1), m1 = default; mclBnFr_neg(ref m1, one); GT K = E(pp.g, pp.gh); var tk = new TableT(K); bool ok1 = true, ok2 = true, okT = true;
            var es = new List<Fr> { zero, one, m1, Shamir.Int(128), Shamir.Int(129), Shamir.Int(255), Shamir.Int(256) }; for (int i = 0; i < 100; i++) es.Add(r.Zp());
            foreach (var e in es)
            {
                G1 a = default; G2 b = default; GT c = default; pp.Tg.Mul(ref a, e); pp.Tgh.Mul(ref b, e); tk.Pow(ref c, e);
                ok1 &= a.Equals(Mul(pp.g, e)); ok2 &= b.Equals(Mul(pp.gh, e)); okT &= c.Equals(Pow(K, e));
            }
            Ok(ok1, "fixed-base G1 = general"); Ok(ok2, "fixed-base G2 = general"); Ok(okT, "fixed-base GT = general");
            bool small = true; for (int i = 1; i <= 10; i++) { G2 z = default; G1 y = default; O.Small2(ref z, pp.gh, i); O.Small1(ref y, pp.g, i); small &= z.Equals(Mul(pp.gh, Shamir.Int(i))) && y.Equals(Mul(pp.g, Shamir.Int(i))); }
            Ok(small, "small-index multiplication");
            // every way of assembling a Miller loop gives the product of pairings
            G1 p = Mul(pp.g, r.Zp()), q = Mul(pp.g, r.Zp()), s = Mul(pp.g, r.Zp()); G2 u = Mul(pp.gh, r.Zp()), v = Mul(pp.gh, r.Zp()), w = Mul(pp.gh, r.Zp());
            Lines lu = new(u), lv = new(v), lw = new(w); GT want2 = Times(E(p, u), E(q, v)), want3 = Times(want2, E(s, w)), f = default;
            GT Fin(GT x) { O.FE(ref x); return x; }
            O.ML10(ref f, p, u); Ok(Fin(f).Equals(E(p, u)), "ML(1,0)"); O.ML01(ref f, p, lu); Ok(Fin(f).Equals(E(p, u)), "ML(0,1)");
            O.ML02(ref f, p, lu, q, lv); Ok(Fin(f).Equals(want2), "ML(0,2)"); O.ML11(ref f, p, u, q, lv); Ok(Fin(f).Equals(want2), "ML(1,1)"); O.ML20(ref f, p, u, q, v); Ok(Fin(f).Equals(want2), "ML(2,0)");
            foreach (Split h in Enum.GetValues<Split>()) { O.Raw12(h, ref f, p, u, q, v, lv, s, w, lw); Ok(Fin(f).Equals(want3), $"ML(1,2) {h}"); O.Raw21(h, ref f, p, u, q, v, s, w, lw); Ok(Fin(f).Equals(want3), $"ML(2,1) {h}"); }
            // points on the curve but outside the prime-order subgroup must be refused
            Ok(WrongSubgroup(48, r), "wrong-subgroup G1 refused"); Ok(WrongSubgroup(96, r), "wrong-subgroup G2 refused");
            byte[] bt = new byte[576]; O.Ser(bt, K); GT g = default; Ok(O.De(ref g, bt) && g.Equals(K), "GT round trip"); bt[570] ^= 1; Ok(!O.De(ref g, bt), "GT element outside the group refused");
        }
        static bool WrongSubgroup(int len, Rng r)
        {
            int seen = 0;
            for (int i = 0; i < 200 && seen < 5; i++)
            {
                var b = r.Bytes(len); b[0] = (byte)(0x80 | (b[0] & 0x0f)); if (len == 96) b[48] &= 0x0f; G1 x = default; G2 y = default;
                Native.mclBn_verifyOrderG1(0); Native.mclBn_verifyOrderG2(0); bool onCurve = len == 48 ? O.De(ref x, b) : O.De(ref y, b);
                Native.mclBn_verifyOrderG1(1); Native.mclBn_verifyOrderG2(1); if (!onCurve) continue; seen++;
                if (len == 48 ? O.De(ref x, b) : O.De(ref y, b)) return false;
            }
            return seen == 5;
        }

        void E17(Params pp, Emura e, Fixture f, Rng r)
        {
            foreach (var q in f.pool)
            {
                var c = new Cert(); G1 resp = default, sk = default, h = default; G2 c0 = default; GT c1 = default, m = default, naive = default; e.IcaCert(c, q.id, r.Zp());
                Ok(e.IssueKey(ref resp, c), "E17 certificate accepted"); e.ObtainKey(ref sk, resp, c.td); mclBnG1_hashAndMapTo(ref h, q.id, q.id.Length);
                Ok(sk.Equals(Mul(h, e.x)), "E17 key = H(ID)^x"); Ok(e.KeyCheck(sk, q.id), "E17 key check accepts"); Ok(!e.KeyCheck(Plus(sk, pp.g), q.id), "E17 key check rejects");
                e.Encrypt(ref c0, ref c1, q.id, q.M, q.r); e.Decrypt(ref m, sk, c0, c1); Ok(m.Equals(q.M), "E17 decrypts");
                naive = Times(q.M, Pow(E(h, e.Y2), q.r)); Ok(c1.Equals(naive) && c0.Equals(Mul(pp.gh, q.r)), "E17 ciphertext = formula of the paper");
                c.sig[7] ^= 1; Ok(!e.IssueKey(ref resp, c), "E17 forged certificate refused");
            }
        }

        void Tb(Params pp, Fixture f, Rng r)
        {
            var tb = f.tb; int n = f.n, k = f.k; string at = $" ({n},{k})"; G1 sk = default, y = default, s2 = default;
            Ok(tb.Y.Equals(Mul(pp.gh, tb.MSK)), "TB Y = g2^MSK" + at);
            for (int trial = 0; trial < 20; trial++)
            {
                var q = f.pool[trial % Fixture.Pool]; f.Use(r, r.Subset(n, k), q);
                for (int lv = 1; lv <= 2; lv++) { Ok(tb.CheckShares(f.mu, f.u, f.T, lv), "TB shares accepted" + at); Ok(tb.Binding5a(f.T, lv), "TB 5a accepted" + at); Ok(tb.BatchShares(f.mu, f.u, f.T, f.rhoK, lv), "TB batch accepted" + at); }
                Ok(tb.CheckSharesAndBinding(f.mu, f.u, f.T), "TB share check with 5a" + at);
                tb.Combine(ref y, f.mu, f.T); tb.Unblind(ref sk, y, f.td, f.T, false); tb.Unblind(ref s2, y, f.td, f.T, true); Ok(sk.Equals(q.sk), "TB key = H(ID)^MSK, set " + string.Join(",", f.T) + at); Ok(s2.Equals(q.sk), "TB unblind with tables" + at);
                tb.CombineUnblind(ref s2, f.mu, f.td, f.T); Ok(s2.Equals(q.sk), "TB merged combine and unblind" + at); Ok(tb.FinalCheck(sk, q.id), "TB final check accepts" + at);
                GT m = default; tb.Decrypt(ref m, sk, q.c1, q.c2); Ok(m.Equals(q.M), "TB decrypts" + at);
                // one bad share
                int bad = r.Int(k); G1 keep = f.mu[bad]; f.mu[bad] = Plus(keep, pp.g);
                for (int lv = 1; lv <= 2; lv++) { Ok(!tb.CheckShares(f.mu, f.u, f.T, lv), "TB bad share refused" + at); Ok(!tb.BatchShares(f.mu, f.u, f.T, f.rhoK, lv), "TB bad share refused by batch" + at); }
                Ok(!tb.CheckSharesAndBinding(f.mu, f.u, f.T), "TB bad share refused with 5a" + at); tb.CombineUnblind(ref s2, f.mu, f.td, f.T); Ok(!tb.FinalCheck(s2, q.id), "TB bad share caught by final check" + at); f.mu[bad] = keep;
                keep = f.u[bad]; f.u[bad] = Plus(keep, pp.g); Ok(!tb.CheckShares(f.mu, f.u, f.T, 1) && !tb.CheckShares(f.mu, f.u, f.T, 2), "TB altered u_i refused" + at); f.u[bad] = keep;
            }
            // encryption against the unoptimised formula
            { var q = f.pool[0]; G1 h = default; mclBnG1_hashAndMapTo(ref h, q.id, q.id.Length); Ok(q.c2.Equals(Times(q.M, Pow(E(h, tb.Y), q.r))) && q.c1.Equals(Mul(pp.gh, q.r)), "TB ciphertext = formula of the paper" + at); }
            // ObtainKey as a whole: silent and cheating KGCs, and too few answers
            for (int t = 0; t < 5; t++)
            {
                var q = f.pool[t]; var I = new int[n]; var ans = new bool[n]; var mu = (G1[])q.mu.Clone(); for (int i = 0; i < n; i++) { I[i] = i + 1; ans[i] = true; }
                var drop = r.Subset(n, n - k); for (int a = 0; a < drop.Length; a++) if (a % 2 == 0) ans[drop[a] - 1] = false; else mu[drop[a] - 1] = Plus(mu[drop[a] - 1], pp.g);
                for (int lv = 1; lv <= 2; lv++) Ok(tb.ObtainKey(ref sk, mu, ans, q.cert, I, lv) && sk.Equals(q.sk), "TB n-k missing or bad answers tolerated" + at);
                int one = 0; while (!ans[one] || Array.IndexOf(drop, one + 1) >= 0) one++; ans[one] = false; Ok(!tb.ObtainKey(ref sk, mu, ans, q.cert, I, 2), "TB k-1 good answers give bottom" + at);
            }
            // forced interpolation from k-1 shares gives a wrong key
            if (k >= 3)
            {
                var small = new TbIbe(pp, n, k - 1, f.ica) { v = tb.v, w = tb.w, Y = tb.Y, LY = tb.LY, SK = tb.SK }; var q = f.pool[1]; var S = r.Subset(n, k - 1); var mu = new G1[k - 1]; var td = new Fr[k - 1]; for (int a = 0; a < k - 1; a++) { mu[a] = q.mu[S[a] - 1]; td[a] = q.td[S[a] - 1]; }
                small.CombineUnblind(ref sk, mu, td, S); Ok(!sk.Equals(q.sk), "TB k-1 shares do not give the key" + at);
            }
            // certificates
            { var c = f.pool[2].cert[0]; G1 o = default; c.sig[3] ^= 4; Ok(!tb.IssueKey(ref o, c, 1), "TB forged signature refused" + at); c.sig[3] ^= 4; c.ub[20] ^= 1; Ok(!tb.IssueKey(ref o, c, 1), "TB altered certificate refused" + at); c.ub[20] ^= 1; Ok(tb.IssueKey(ref o, c, 1), "TB restored certificate accepted" + at); }
            // dual commitment
            Ok(tb.Binding5b() && tb.Binding5c(f.rhoN), "TB 5b and 5c accept" + at); Ok(tb.Binding5aBatch(f.T, f.rhoK), "TB 5a in one batch accepts" + at);
            foreach (int bad in f.T) { var w0 = tb.w[bad - 1]; tb.w[bad - 1] = Plus(w0, pp.g); mclBnG1_normalize(ref tb.w[bad - 1], tb.w[bad - 1]); Ok(!tb.Binding5aBatch(f.T, f.rhoK), "TB altered w_i refused by 5a in one batch" + at); tb.w[bad - 1] = w0; }
            { int i = r.Int(n); var w0 = tb.w[i]; tb.w[i] = Plus(w0, pp.g); mclBnG1_normalize(ref tb.w[i], tb.w[i]); Ok(!tb.Binding(i + 1, 1) && !tb.Binding(i + 1, 2) && !tb.Binding5b() && !tb.Binding5c(f.rhoN), "TB altered w_i refused by 5a, 5b, 5c" + at); tb.w[i] = w0; }
            { int i = r.Int(n); var v0 = tb.v[i]; tb.v[i] = Plus(v0, pp.gh); mclBnG2_normalize(ref tb.v[i], tb.v[i]); Ok(!tb.Binding(i + 1, 1) && !tb.Binding5b() && !tb.Binding5c(f.rhoN), "TB altered v_i refused" + at); tb.v[i] = v0; }
            {   // two errors that cancel in the plain product
                var a = tb.w[0]; var b = tb.w[n - 1]; G1 nb = default; tb.w[0] = Plus(a, pp.g); mclBnG1_neg(ref nb, pp.g); tb.w[n - 1] = Plus(b, nb); mclBnG1_normalize(ref tb.w[0], tb.w[0]); mclBnG1_normalize(ref tb.w[n - 1], tb.w[n - 1]);
                var ones = new Fr[n]; for (int i = 0; i < n; i++) ones[i] = Shamir.Int(1);
                Ok(tb.Binding5c(ones), "cancelling errors do pass without random weights" + at); Ok(!tb.Binding5c(f.rhoN), "TB 5c refuses cancelling errors" + at); tb.w[0] = a; tb.w[n - 1] = b;
            }
        }

        void Dkg(Params pp, Fixture f, Rng r)
        {
            string at = $" ({f.n},{f.k})"; var s = DkgKgc.Create(f.n, f.k, r); Fixture.RunDkg(pp, s); Fr sum = default; foreach (var x in s) mclBnFr_add(ref sum, sum, x.a[0]);
            bool same = true; foreach (var x in s) same &= x.Y.Equals(Mul(pp.gh, sum)); Ok(same, "DKG: all KGCs derive the same Y" + at);
            int j = 1 % f.n; Fr keep = s[0].inShare[j]; mclBnFr_add(ref s[0].inShare[j], keep, Shamir.Int(1)); Ok(!s[0].VerifyShares(pp), "DKG altered share refused" + at); s[0].inShare[j] = keep;
            var A = s[0].R[j][f.k - 1]; s[0].R[j][f.k - 1] = Plus(A, pp.gh); Ok(!s[0].VerifyShares(pp), "DKG altered commitment refused" + at); s[0].R[j][f.k - 1] = A; Ok(s[0].VerifyShares(pp), "DKG restored" + at);
        }

        static BbhKey Bump(Params pp, Bbh b, BbhKey s, int part)
        {
            if (part == 0) { if (b.W0in1) s.w0_1 = Plus(s.w0_1, pp.g); else s.w0_2 = Plus(s.w0_2, pp.gh); } else { if (b.W1in1) s.w1_1 = Plus(s.w1_1, pp.g); else s.w1_2 = Plus(s.w1_2, pp.gh); }
            return s;
        }
        void BbhAll(Params pp, Fixture f, int c, Rng r)
        {
            var b = f.bbh[c]; string at = $" {b.cfg} ({f.n},{f.k})"; int k = f.k; Ok(b.CopiesConsistent(), "BBH copies consistent" + at);
            for (int trial = 0; trial < 20; trial++)
            {
                var q = f.pool[trial % Fixture.Pool]; f.Use(r, r.Subset(f.n, k), q); var s = f.sh[c]; b.PrepareF(q.id); BbhKey key = default; GT m = default;
                Ok(b.CheckShares(s, f.T, 1) && b.CheckShares(s, f.T, 2), "BBH shares accepted" + at); Ok(b.BatchShares(s, f.T, f.rhoK), "BBH batch accepted" + at);
                b.Combine(ref key, s, f.T); Ok(b.FinalCheck(key), "BBH combined key valid" + at);
                Ok(KeyMatchesFormula(pp, b, key, q.id), "BBH w0 = g2^alpha F^r" + at);
                Ok(b.DecryptFull(ref m, key, q.id, q.ct[c]) && m.Equals(q.M), "BBH decrypts, as original" + at); Ok(b.DecryptCtCheck(ref m, key, q.id, q.ct[c]) && m.Equals(q.M), "BBH decrypts, ciphertext check" + at); b.DecryptPlain(ref m, key, q.ct[c]); Ok(m.Equals(q.M), "BBH decrypts, no checks" + at);
                int bad = r.Int(k);
                for (int part = 0; part < 2; part++)
                {
                    var keep = s[bad]; s[bad] = Bump(pp, b, keep, part); Ok(!b.CheckShares(s, f.T, 1) && !b.CheckShares(s, f.T, 2) && !b.BatchShares(s, f.T, f.rhoK), "BBH bad share refused" + at);
                    BbhKey k2 = default; b.Combine(ref k2, s, f.T); Ok(!b.FinalCheck(k2) && !b.DecryptFull(ref m, k2, q.id, q.ct[c]), "BBH bad key refused" + at); s[bad] = keep;
                }
                var ct = q.ct[c]; if (b.Bin1) ct.B1 = Plus(ct.B1, pp.g); else ct.B2 = Plus(ct.B2, pp.gh); Ok(!b.DecryptFull(ref m, key, q.id, ct) && !b.DecryptCtCheck(ref m, key, q.id, ct), "BBH altered B refused" + at);
                ct = q.ct[c]; if (b.Cin1) ct.C1 = Plus(ct.C1, pp.g); else ct.C2 = Plus(ct.C2, pp.gh); Ok(!b.DecryptFull(ref m, key, q.id, ct) && !b.DecryptCtCheck(ref m, key, q.id, ct), "BBH altered C refused" + at);
                Ok(!b.DecryptFull(ref m, key, f.pool[(trial + 1) % Fixture.Pool].id, q.ct[c]), "BBH other identity refused" + at);
            }
            // altered u_i (level 1 uses the point itself) and altered copies of g1, h1
            f.Use(r, r.Subset(f.n, k), f.pool[0]); b.PrepareF(f.R.id); int i = f.T[0] - 1;
            if (b.Uin1) { var u = b.u1[i]; b.u1[i] = Plus(u, pp.g); Ok(!b.CheckShares(f.sh[c], f.T, 1), "BBH altered u_i refused" + at); b.u1[i] = u; } else { var u = b.u2[i]; b.u2[i] = Plus(u, pp.gh); Ok(!b.CheckShares(f.sh[c], f.T, 1), "BBH altered u_i refused" + at); b.u2[i] = u; }
            { var g = b.g1h; b.g1h = Plus(g, pp.gh); Ok(!b.CopiesConsistent(), "BBH g1 copies differ: refused" + at); b.g1h = g; }
            if (b.cfg is 'C' or 'D') { var h = b.h1h; b.h1h = Plus(h, pp.gh); Ok(!b.CopiesConsistent(), "BBH h1 copies differ: refused" + at); b.h1h = h; }
            // forced interpolation from k-1 shares
            if (k >= 3)
            {
                var d = new Fr[k - 1]; var S = r.Subset(f.n, k - 1); Shamir.Lagrange(d, S, k - 1); BbhKey z = default;
                for (int a = 0; a < k - 1; a++) { var s = f.R.sh[c][S[a] - 1]; if (b.W0in1) z.w0_1 = Plus(z.w0_1, Mul(s.w0_1, d[a])); else z.w0_2 = Plus(z.w0_2, Mul(s.w0_2, d[a])); if (b.W1in1) z.w1_1 = Plus(z.w1_1, Mul(s.w1_1, d[a])); else z.w1_2 = Plus(z.w1_2, Mul(s.w1_2, d[a])); }
                Ok(!b.FinalCheck(z), "BBH k-1 shares do not give a key" + at);
            }
            // encryption against the unoptimised formula
            { var q = f.pool[0]; var ct = q.ct[c]; Fr h = default; Bbh.HashId(ref h, q.id); bool ok = ct.A.Equals(Times(q.M, Pow(b.K, q.r))); ok &= b.Bin1 ? ct.B1.Equals(Mul(pp.g, q.r)) : ct.B2.Equals(Mul(pp.gh, q.r)); ok &= b.Cin1 ? ct.C1.Equals(Mul(Plus(Mul(b.g1, h), b.h1), q.r)) : ct.C2.Equals(Mul(Plus(Mul(b.g1h, h), b.h1h), q.r)); Ok(ok, "BBH ciphertext = formula of the paper" + at); }
        }
        /// <summary>e(w0, g) = e(g2^alpha, g) e(F, w1), evaluated with plain pairings.</summary>
        static bool KeyMatchesFormula(Params pp, Bbh b, BbhKey s, byte[] id)
        {
            Fr h = default; Bbh.HashId(ref h, id); GT l = b.W0in1 ? E(s.w0_1, pp.gh) : E(pp.g, s.w0_2); GT x = b.W0in1 ? E(Mul(b.q1, b.MSK), pp.gh) : E(pp.g, Mul(b.q2, b.MSK));
            GT y = b.W1in1 ? E(s.w1_1, Plus(Mul(b.g1h, h), b.h1h)) : E(Plus(Mul(b.g1, h), b.h1), s.w1_2); return l.Equals(Times(x, y));
        }
        void BbhDealerFree(Params pp, Fixture f, Rng r)
        {
            foreach (char cf in "CD")
            {
                string at = $" {cf} ({f.n},{f.k})"; var s = BbhDkgKgc.Create(cf, f.n, f.k, r); foreach (var x in s) { x.Commit(pp); x.Shares(); } BbhDkgKgc.Deliver(s); bool ok = true; foreach (var x in s) { ok &= x.VerifyShares(pp); x.Publish(pp); } Ok(ok, "BBH+DKG shares accepted" + at);
                var b = BbhDkgKgc.Adopt(pp, s); Ok(b.CopiesConsistent(), "BBH+DKG copies consistent" + at); var id = r.Bytes(32); var T = r.Subset(f.n, f.k); var sh = new BbhKey[f.k]; for (int a = 0; a < f.k; a++) b.Issue(ref sh[a], T[a], id, r.Zp());
                b.PrepareF(id); BbhKey key = default; BbhCt ct = default; GT m = default, M = E(pp.g, pp.gh); Ok(b.CheckShares(sh, T, 1) && b.CheckShares(sh, T, 2), "BBH+DKG key shares accepted" + at); b.Combine(ref key, sh, T); b.Encrypt(ref ct, id, M, r.Zp()); Ok(b.DecryptFull(ref m, key, id, ct) && m.Equals(M), "BBH+DKG decrypts" + at);
                mclBnFr_add(ref s[0].inShare[1], s[0].inShare[1], Shamir.Int(1)); Ok(!s[0].VerifyShares(pp), "BBH+DKG altered share refused" + at);
            }
        }
    }
}
