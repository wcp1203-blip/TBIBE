// The measured items. The timing build times Run; the counting build runs the same Run once
// and compares the counters with Expect, the formula of the implementation plan.
using System;
using System.Collections.Generic;
using static mcl.MCL;

namespace TbibeBench
{
    public sealed class Item
    {
        public string Scheme, Role, Phase; public char Cfg = '-'; public int Level, N, K, Inner = 1; public bool Slow;
        public Fixture Fx; public Action Prep; public Func<bool> Run; public SortedDictionary<string, int> Expect;
        public string Key => $"{Scheme}/{Cfg}/{Level}/{N}/{K}/{Role}/{Phase}";
    }

    public static class Items
    {
        /// <summary>F("H1", 1, "E1f", k, ...): expected counts; zero entries are dropped.</summary>
        public static SortedDictionary<string, int> F(params object[] a)
        {
            var d = new SortedDictionary<string, int>(StringComparer.Ordinal);
            for (int i = 0; i < a.Length; i += 2) { int c = (int)a[i + 1]; if (c == 0) continue; d.TryGetValue((string)a[i], out int v); d[(string)a[i]] = v + c; }
            return d;
        }
        static byte[] Bytes(in G1 x) { var b = new byte[48]; O.Ser(b, x); return b; }
        static byte[] Bytes(in G2 x) { var b = new byte[96]; O.Ser(b, x); return b; }
        static G1 in1; static G2 in2;
        static bool Read(byte[] b) => b.Length == 48 ? O.De(ref in1, b) : O.De(ref in2, b);
        static int LagMul(int k) => k * (2 * k - 3);

        public static List<Item> Build(Fixture[] fx, Emura e17, Params pp)
        {
            var L = new List<Item>(); var f0 = fx[0];
            // Items below do not depend on (n,k); they use the first fixture's request pool.
            var cert = new Cert(); G1 g = default; G2 h2 = default; GT t = default, m = default; Fr z = default;
            byte[] b48 = new byte[48], b96 = new byte[96], bT = new byte[576];
            var eR = new Cert[Fixture.Pool]; var eResp = new G1[Fixture.Pool]; var eSk = new G1[Fixture.Pool]; var eC0 = new G2[Fixture.Pool]; var eC1 = new GT[Fixture.Pool]; var eRespB = new byte[Fixture.Pool][];
            for (int q = 0; q < Fixture.Pool; q++)
            {
                var r = f0.pool[q]; eR[q] = new Cert(); e17.IcaCert(eR[q], r.id, r.td[0]); eR[q].u = Fixture.Via(eR[q].u, eR[q].ub); eRespB[q] = new byte[48];
                e17.IssueKey(ref eResp[q], eR[q]); eResp[q] = Fixture.Via(eResp[q], eRespB[q]); e17.ObtainKey(ref eSk[q], eResp[q], r.td[0]); eSk[q] = Fixture.Via(eSk[q], new byte[48]);
                e17.Encrypt(ref eC0[q], ref eC1[q], r.id, r.M, r.r); eC0[q] = Fixture.Via(eC0[q], new byte[96]);
            }
            int ix() => Array.IndexOf(f0.pool, f0.R);
            int qi = 0; Action pick = () => qi = ix();
            void Fix(string s, char c, string role, string phase, Func<bool> run, SortedDictionary<string, int> ex, Action prep = null, int inner = 1, int level = 0, bool slow = false)
                => L.Add(new Item { Scheme = s, Cfg = c, Role = role, Phase = phase, Run = run, Expect = ex, Prep = prep, Inner = inner, Level = level, Fx = f0, Slow = slow });

            // ---- E-17
            var setupE = new Emura(pp, e17.ica); Fr sx = e17.x;
            Fix("E17", '-', "KGC", "setup", () => { setupE.KeyGen(sx); return true; }, F("E1f", 1, "E2f", 1), inner: 4);
            Fix("E17", '-', "ICA", "cert", () => { e17.IcaCert(cert, f0.R.id, f0.R.td[0]); return true; }, F("H1", 1, "E1f", 1, "A1", 1, "Sign", 1));
            Fix("E17", '-', "KGC", "issue_verify", () => e17.VerifyCert(eR[qi]), F("Vrfy", 1), pick);
            Fix("E17", '-', "KGC", "issue_exp", () => { e17.IssueExp(ref g, eR[qi].u); return true; }, F("E1", 1), pick);
            Fix("E17", '-', "KGC", "deser_request", () => O.De(ref g, eR[qi].ub), F(), pick);
            byte[] rs = new byte[48]; G1 rj = default;
            Fix("E17", '-', "KGC", "ser_response", () => { O.Ser(rs, rj); return true; }, F(), () => { pick(); e17.IssueExp(ref rj, eR[qi].u); });
            Fix("E17", '-', "user", "precompute_level1", () => { e17.RebuildUserLevel1(); return true; }, F("Tab1", 1), slow: true);
            Fix("E17", '-', "user", "deser_response", () => O.De(ref g, eRespB[qi]), F(), pick);
            Fix("E17", '-', "user", "deser_cert", () => O.De(ref z, f0.R.tdB[0]), F(), pick, inner: 100);
            Fix("E17", '-', "user", "unblind", () => { e17.ObtainKey(ref g, eResp[qi], f0.R.td[0]); return true; }, F("E1f", 1, "A1", 1), pick, inner: 4);
            Fix("E17", '-', "user", "key_check", () => e17.KeyCheck(eSk[qi], f0.R.id), F("H1", 1, "ML(0,2)", 1, "FE", 1), pick);
            Fix("E17", '-', "owner", "encrypt", () => { e17.Encrypt(ref h2, ref t, f0.R.id, f0.R.M, f0.R.r); return true; }, F("H1", 1, "E1", 1, "E2f", 1, "ML(0,1)", 1, "FE", 1, "AT", 1));
            Fix("E17", '-', "user", "decrypt", () => { e17.Decrypt(ref m, eSk[qi], eC0[qi], eC1[qi]); return m.Equals(f0.R.M); }, F("ML(1,0)", 1, "FE", 1, "AT", 1), pick);

            // Published values are read once by each user, with the subgroup check. "system" holds what key retrieval itself needs.
            byte[] y1B = Bytes(e17.Y1), y2B = Bytes(e17.Y2);
            Fix("E17", '-', "user", "read_params_system", () => O.De(ref g, y1B), F());
            Fix("E17", '-', "user", "read_params_key_check", () => O.De(ref h2, y2B), F());

            // ---- TB-IBE, parts that do not depend on (n,k)
            var tb0 = f0.tb;
            Fix("TBIBE", '-', "KGC", "issue_verify", () => tb0.VerifyCert(f0.R.cert[0]), F("Vrfy", 1));
            Fix("TBIBE", '-', "KGC", "issue_exp", () => { tb0.IssueExp(ref g, f0.R.cert[0].u, 1); return true; }, F("E1", 1));
            Fix("TBIBE", '-', "KGC", "deser_request", () => O.De(ref g, f0.R.cert[0].ub), F());
            Fix("TBIBE", '-', "KGC", "ser_response", () => { O.Ser(rs, rj); return true; }, F(), () => tb0.IssueExp(ref rj, f0.R.cert[0].u, 1));
            Fix("TBIBE", '-', "owner", "encrypt", () => { tb0.Encrypt(ref h2, ref t, f0.R.id, f0.R.M, f0.R.r); return true; }, F("H1", 1, "E1", 1, "E2f", 1, "ML(0,1)", 1, "FE", 1, "AT", 1));
            Fix("TBIBE", '-', "user", "decrypt", () => { tb0.Decrypt(ref m, f0.R.sk, f0.R.c1, f0.R.c2); return m.Equals(f0.R.M); }, F("ML(1,0)", 1, "FE", 1, "AT", 1));
            // The ciphertext format is (G2, GT) in both schemes; one reader serves both.
            Action serCt = () => { O.Ser(b96, f0.R.c1); O.Ser(bT, f0.R.c2); };
            foreach (var s in new[] { "E17", "TBIBE" }) Fix(s, '-', "user", "deser_ct", () => O.De(ref h2, b96) && O.De(ref t, bT), F(), serCt);
            Fix("TBIBE", '-', "user", "final_check", () => tb0.FinalCheck(f0.R.sk, f0.R.id), F("H1", 1, "ML(0,2)", 1, "FE", 1));

            // ---- BBH, parts that do not depend on (n,k)
            for (int ci = 0; ci < 4; ci++)
            {
                int c = ci; char cf = Fixture.Cfgs[c]; var b = f0.bbh[c]; BbhKey sh = default; BbhCt ct = default;
                int f1 = cf switch { 'A' => 2, 'B' => 1, 'C' => 0, _ => 3 }, f2 = 3 - f1; bool a1 = b.W0in1; string A = a1 ? "A1" : "A2";
                Fix("BBH", cf, "KGC", "issue", () => { b.Issue(ref sh, 1, f0.R.id, f0.R.rB[0]); return true; }, F("Zmul", 1, "E1f", f1, "E2f", f2, A, 2));
                byte[] s0 = new byte[b.W0in1 ? 48 : 96], s1 = new byte[b.W1in1 ? 48 : 96]; BbhKey raw = default;
                Fix("BBH", cf, "KGC", "ser_response", () => { if (b.W0in1) O.Ser(s0, raw.w0_1); else O.Ser(s0, raw.w0_2); if (b.W1in1) O.Ser(s1, raw.w1_1); else O.Ser(s1, raw.w1_2); return true; }, F(), () => b.Issue(ref raw, 1, f0.R.id, f0.R.rB[0]));
                var own = new Bbh(pp, cf, f0.n, f0.k) { g1 = b.g1, g1h = b.g1h, q1 = b.q1, q2 = b.q2 };
                Fix("BBH", cf, "owner", "precompute_pairing", () => { own.ComputeK(); return own.K.Equals(b.K); }, F("ML(1,0)", 1, "FE", 1), slow: true);
                Fix("BBH", cf, "user", "precompute_level1", () => { b.RebuildUserLevel1(); return true; }, F(b.W1in1 ? "Tab2" : "Tab1", 1, "P", b.W0in1 ? 0 : 1), slow: true);
                bool fIn1 = !b.W1in1;
                // F needs g1 and h1 in one group; the share check also needs g2. The other copies serve encryption and decryption only.
                byte[][] ps = { fIn1 ? Bytes(b.g1) : Bytes(b.g1h), fIn1 ? Bytes(b.h1) : Bytes(b.h1h), a1 ? Bytes(b.q1) : Bytes(b.q2) };
                Fix("BBH", cf, "user", "read_params_system", () => Read(ps[0]) & Read(ps[1]) & Read(ps[2]), F());
                Fix("BBH", cf, "user", "prepare_F", () => { b.PrepareF(f0.R.id); return true; }, fIn1 ? F("E1f", 1, "A1", 1, "Norm1", 1) : F("E2f", 1, "A2", 1, "Norm2", 1, "P", 1), inner: 4);
                Fix("BBH", cf, "user", "prepare_F_point", () => { b.PrepareF(f0.R.id, false); return true; }, fIn1 ? F("E1f", 1, "A1", 1, "Norm1", 1) : F("E2f", 1, "A2", 1, "Norm2", 1), inner: 4);
                Fix("BBH", cf, "user", "final_check", () => b.FinalCheck(f0.R.key[c]), F(cf is 'A' or 'D' ? "ML(1,1)" : "ML(2,0)", 1, "FE", 1), () => b.PrepareF(f0.R.id));
                int e1 = cf switch { 'A' => 2, 'B' => 1, 'C' => 3, _ => 0 };
                Fix("BBH", cf, "owner", "encrypt", () => { b.Encrypt(ref ct, f0.R.id, f0.R.M, f0.R.r); return true; }, F("Zmul", 1, "ETf", 1, "AT", 1, "E1f", e1, "E2f", 3 - e1, b.Cin1 ? "A1" : "A2", 1));
                var full = cf switch
                {
                    'A' => F("E1f", 1, "A1", 1, "Norm1", 1, "P", 2, "ML(0,2)", 3, "FE", 3, "AT", 1),
                    'B' => F("E2f", 1, "A2", 1, "Norm2", 1, "P", 3, "ML(0,2)", 3, "FE", 3, "AT", 1),
                    _ => F("E1f", 1, "A1", 1, "Norm1", 1, "E2f", 1, "A2", 1, "Norm2", 1, "P", 2, "ML(1,1)", 1, "ML(0,2)", 2, "FE", 3, "AT", 1)
                };
                var cto = cf switch
                {
                    'A' => F("E1f", 1, "A1", 1, "Norm1", 1, "P", 1, "ML(0,2)", 1, "ML(1,1)", 1, "FE", 2, "AT", 1),
                    'B' => F("E2f", 1, "A2", 1, "Norm2", 1, "P", 1, "ML(1,1)", 2, "FE", 2, "AT", 1),
                    'C' => F("E2f", 1, "A2", 1, "Norm2", 1, "ML(1,1)", 1, "ML(2,0)", 1, "FE", 2, "AT", 1),
                    _ => F("E1f", 1, "A1", 1, "Norm1", 1, "P", 2, "ML(0,2)", 2, "FE", 2, "AT", 1)
                };
                Fix("BBH", cf, "user", "decrypt_full", () => b.DecryptFull(ref m, f0.R.key[c], f0.R.id, f0.R.ct[c]) && m.Equals(f0.R.M), full);
                Fix("BBH", cf, "user", "decrypt_ctcheck", () => b.DecryptCtCheck(ref m, f0.R.key[c], f0.R.id, f0.R.ct[c]) && m.Equals(f0.R.M), cto);
                Fix("BBH", cf, "user", "decrypt_plain", () => { b.DecryptPlain(ref m, f0.R.key[c], f0.R.ct[c]); return m.Equals(f0.R.M); }, F("ML(2,0)", 1, "FE", 1, "AT", 1));
                byte[] bB = new byte[b.Bin1 ? 48 : 96], bC = new byte[b.Cin1 ? 48 : 96]; G1 g2nd = default; G2 h2nd = default;
                Fix("BBH", cf, "user", "deser_ct", () => (b.Bin1 ? O.De(ref g, bB) : O.De(ref h2, bB)) && (b.Cin1 ? O.De(ref g2nd, bC) : O.De(ref h2nd, bC)) && O.De(ref t, bT), F(),
                    () => { ref var x = ref f0.R.ct[c]; if (b.Bin1) O.Ser(bB, x.B1); else O.Ser(bB, x.B2); if (b.Cin1) O.Ser(bC, x.C1); else O.Ser(bC, x.C2); O.Ser(bT, x.A); });
                Fix("BBH", cf, "anyone", "copies_check", () => b.CopiesConsistent(), F("ML(1,1)", cf is 'C' or 'D' ? 2 : 1, "FE", cf is 'C' or 'D' ? 2 : 1));
            }

            // ---- parts that depend on (n,k)
            foreach (var f in fx)
            {
                int n = f.n, k = f.k; var tb = f.tb;
                void Add(string s, char c, int lv, string role, string phase, Func<bool> run, SortedDictionary<string, int> ex, Action prep = null, int inner = 1, bool slow = false)
                    => L.Add(new Item { Scheme = s, Cfg = c, Level = lv, N = n, K = k, Role = role, Phase = phase, Run = run, Expect = ex, Prep = prep, Inner = inner, Fx = f, Slow = slow });
                var cs = new Cert[n]; for (int i = 0; i < n; i++) cs[i] = new Cert(); G1 o = default; G1[] tmp1 = new G1[1]; G2[] tmp2 = new G2[1]; Fr tz = default; var dl = new Fr[k];
                Add("TBIBE", '-', 0, "ICA", "cert_k", () => { tb.IcaCert(cs, k, f.R.id, f.R.td); return true; }, F("H1", 1, "E1f", k, "A1", k, "Sign", k));
                if (n != k) Add("TBIBE", '-', 0, "ICA", "cert_n", () => { tb.IcaCert(cs, n, f.R.id, f.R.td); return true; }, F("H1", 1, "E1f", n, "A1", n, "Sign", n));
                Add("TBIBE", '-', 0, "user", "deser_cert", () => { bool ok = true; for (int a = 0; a < k; a++) ok &= O.De(ref tmp1[0], f.certs[a].ub) & O.De(ref tz, f.R.tdB[f.T[a] - 1]); return ok; }, F());
                Add("TBIBE", '-', 0, "user", "deser_shares", () => { bool ok = true; for (int a = 0; a < k; a++) ok &= O.De(ref tmp1[0], f.R.muB[f.T[a] - 1]); return ok; }, F());
                byte[][] vB = Array.ConvertAll(tb.v, x => Bytes(x)), wB = Array.ConvertAll(tb.w, x => Bytes(x));
                Add("TBIBE", '-', 0, "user", "read_params_k", () => { bool ok = true; foreach (int i in f.T) ok &= Read(vB[i - 1]) & Read(wB[i - 1]); return ok; }, F());
                Add("TBIBE", '-', 0, "user", "read_params_n", () => { bool ok = true; for (int i = 0; i < n; i++) ok &= Read(vB[i]) & Read(wB[i]); return ok; }, F());
                for (int lvl = 1; lvl <= 2; lvl++)
                {
                    int lv = lvl; string ml = lv == 1 ? "ML(1,1)" : "ML(0,2)";
                    Add("TBIBE", '-', lv, "user", "share_check", () => tb.CheckShares(f.mu, f.u, f.T, lv), F(ml, k, "FE", k));
                    Add("TBIBE", '-', lv, "user", "binding_5a", () => tb.Binding5a(f.T, lv), F(ml, k, "FE", k));
                    int rest = (k + 1 - 2) / 2, odd = (k + 1 - 2) % 2;
                    Add("TBIBE", '-', lv, "user", "batch_check", () => tb.BatchShares(f.mu, f.u, f.T, f.rhoK, lv),
                        lv == 1 ? F($"M1s({k})", 1, "E1s", k, $"ML({k + 1},0)", 1, "FE", 1) : F($"M1s({k})", 1, "E1s", k, "ML(0,2)", 1 + rest, "ML(0,1)", odd, "AT", rest + odd, "FE", 1));
                }
                Add("TBIBE", '-', 1, "user", "share_check_and_5a", () => tb.CheckSharesAndBinding(f.mu, f.u, f.T), F("P", k, "ML(0,2)", 2 * k, "FE", 2 * k));
                Add("TBIBE", '-', 0, "user", "combine", () => { tb.Combine(ref o, f.mu, f.T); return true; }, F("Zmul", LagMul(k), "Zinv", k, $"M1({k})", 1));
                Add("both", '-', 0, "user", "lagrange", () => { Shamir.Lagrange(dl, f.T, k); return true; }, F("Zmul", LagMul(k), "Zinv", k), inner: 50);
                Action refresh = () => tb.Combine(ref o, f.mu, f.T);
                Add("TBIBE", '-', 0, "user", "unblind", () => { tb.Unblind(ref o, f.y, f.td, f.T, false); return true; }, F("Zmul", k, $"M1({k})", 1, "A1", 1), refresh);
                Add("TBIBE", '-', 0, "user", "unblind_tables", () => { tb.Unblind(ref o, f.y, f.td, f.T, true); return true; }, F("Zmul", k, "E1f", k, "A1", k), refresh);
                Add("TBIBE", '-', 0, "user", "combine_unblind_merged", () => { tb.CombineUnblind(ref o, f.mu, f.td, f.T); return true; }, F("Zmul", LagMul(k) + k, "Zinv", k, $"M1({2 * k})", 1));
                Add("TBIBE", '-', 0, "verifier", "binding_5b", () => tb.Binding5b(), F("ML(1,1)", n, "FE", n));
                Add("TBIBE", '-', 0, "verifier", "binding_5c", () => tb.Binding5c(f.rhoN), F($"M1s({n})", 1, $"M2s({n})", 1, "ML(1,1)", 1, "FE", 1));
                Add("TBIBE", '-', 0, "user", "binding_5a_batch", () => tb.Binding5aBatch(f.T, f.rhoK), F($"M1s({k})", 1, $"M2s({k})", 1, "ML(1,1)", 1, "FE", 1));
                Add("TBIBE", '-', 2, "anyone", "precompute", () => { tb.RebuildLevel2(); return true; }, F("P", n), slow: true);
                Add("TBIBE", '-', 0, "anyone", "precompute_tables", () => { tb.RebuildTables(); return true; }, F("Tab1", n), slow: true);

                for (int ci = 0; ci < 4; ci++)
                {
                    int c = ci; char cf = Fixture.Cfgs[c]; var b = f.bbh[c]; BbhKey key = default; Action pf = () => b.PrepareF(f.R.id);
                    for (int lvl = 1; lvl <= 2; lvl++)
                    {
                        int lv = lvl; string ml = lv == 1 ? (cf is 'A' or 'C' ? "ML(2,1)" : "ML(1,2)") : cf switch { 'C' => "ML(2,0)", 'D' => "ML(0,2)", _ => "ML(1,1)" };
                        Add("BBH", cf, lv, "user", "share_check", () => b.CheckShares(f.sh[c], f.T, lv), F(ml, k, "FE", k), pf);
                    }
                    byte[][] uB = b.Uin1 ? Array.ConvertAll(b.u1, x => Bytes(x)) : Array.ConvertAll(b.u2, x => Bytes(x));
                    Add("BBH", cf, 0, "user", "read_params_k", () => { bool ok = true; foreach (int i in f.T) ok &= Read(uB[i - 1]); return ok; }, F());
                    Add("BBH", cf, 0, "user", "read_params_n", () => { bool ok = true; for (int i = 0; i < n; i++) ok &= Read(uB[i]); return ok; }, F());
                    int m1 = (b.W0in1 ? 1 : 0) + (b.W1in1 ? 1 : 0), u = b.Uin1 ? 1 : 0;
                    Add("BBH", cf, 0, "user", "combine", () => { b.Combine(ref key, f.sh[c], f.T); return true; }, F("Zmul", LagMul(k), "Zinv", k, $"M1({k})", m1, $"M2({k})", 2 - m1));
                    Add("BBH", cf, 0, "user", "batch_check", () => b.BatchShares(f.sh[c], f.T, f.rhoK), F($"M1s({k})", m1 + u, $"M2s({k})", 3 - m1 - u, "ML(2,1)", 1, "FE", 1), pf);
                    Add("BBH", cf, 0, "user", "deser_shares", () =>
                    {
                        bool ok = true;
                        for (int a = 0; a < k; a++) { int i = f.T[a] - 1; ok &= b.W0in1 ? O.De(ref tmp1[0], f.R.sh0B[c][i]) : O.De(ref tmp2[0], f.R.sh0B[c][i]); ok &= b.W1in1 ? O.De(ref tmp1[0], f.R.sh1B[c][i]) : O.De(ref tmp2[0], f.R.sh1B[c][i]); }
                        return ok;
                    }, F());
                    var su = new Bbh(pp, cf, n, k); var r = new Rng($"dealer/{cf}/{n}/{k}"); var a0 = new Fr[k]; Fr be = r.Zp(), ga = r.Zp(); for (int l = 0; l < k; l++) a0[l] = r.Zp();
                    (int e1f, int e2f, int e1, int e2) = cf switch { 'A' => (3, n + 1, n, 0), 'B' => (n + 1, 3, 0, n), 'C' => (n + 2, 3, 0, n), _ => (3, n + 2, n, 0) };
                    Add("BBH", cf, 0, "dealer", "setup", () => { su.Setup(a0, be, ga); return true; }, F("E1f", e1f, "E2f", e2f, "E1", e1, "E2", e2, "Zmul", n * (k - 1)), slow: true);
                    Add("BBH", cf, 0, "dealer", "key_delivery", () => b.DeliverKeys(), F(), slow: true);
                    Add("BBH", cf, 2, "anyone", "precompute", () => { b.RebuildLevel2(); return true; }, F(b.Uin1 ? "ML(0,1)" : "ML(1,0)", n, "FE", n), slow: true);
                }
            }
            return L;
        }

        /// <summary>DKG phases: name, action for one KGC, expected counts for one KGC.</summary>
        public static (string, Action<int>, SortedDictionary<string, int>)[] TbDkg(Params pp, DkgKgc[] s)
        {
            int n = s.Length, k = s[0].k;
            return new (string, Action<int>, SortedDictionary<string, int>)[] {
                ("dkg_commit", i => s[i].Commit(pp), F("E2f", k)), ("dkg_shares", i => s[i].Shares(), F("Zmul", n * (k - 1))),
                ("dkg_serialize", i => s[i].Serialize(), F()), ("dkg_receive", i => { if (!s[i].Receive(s)) throw new Exception("message"); }, F()),
                ("dkg_verify", i => { if (!s[i].VerifyShares(pp)) throw new Exception("share"); }, F("E2f", n - 1, "e2", (n - 1) * (k - 1), "A2", (n - 1) * (k - 1))),
                ("dkg_publish", i => s[i].Publish(pp), F("E2f", 1, "E1f", 1, "A2", n - 1)) };
        }
        public static (string, Action<int>, SortedDictionary<string, int>)[] BbhDkg(Params pp, BbhDkgKgc[] s, int k)
        {
            int n = s.Length; bool C = s[0].cfg == 'C'; string f = C ? "E1f" : "E2f", o = C ? "E2f" : "E1f", a = C ? "A1" : "A2", e = C ? "e1" : "e2";
            return new (string, Action<int>, SortedDictionary<string, int>)[] {
                ("dkg_commit", i => s[i].Commit(pp), F(f, k, o, 1, "E1f", 1, "E2f", 1)), ("dkg_shares", i => s[i].Shares(), F("Zmul", n * (k - 1))),
                ("dkg_serialize", i => s[i].Serialize(), F()), ("dkg_receive", i => { if (!s[i].Receive(s)) throw new Exception("message"); }, F()),
                ("dkg_verify", i => { if (!s[i].VerifyShares(pp)) throw new Exception("share"); }, F(f, n - 1, e, (n - 1) * (k - 1), a, (n - 1) * (k - 1))),
                ("dkg_publish", i => s[i].Publish(pp), F(f, 1, C ? "H2" : "H1", 1, C ? "E2" : "E1", 1, "A1", 2 * (n - 1), "A2", 2 * (n - 1))) };
        }
    }
}
