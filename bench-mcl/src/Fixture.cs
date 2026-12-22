// Inputs for tests and measurements. Everything a party "receives" has gone through
// serialisation and deserialisation, so points are affine as they would be in practice.
using System;
using static mcl.MCL;

namespace TbibeBench
{
    public sealed class Fixture
    {
        public const int Pool = 8, IdBytes = 32;
        public static readonly char[] Cfgs = { 'A', 'B', 'C', 'D' };
        public readonly Params pp; public readonly int n, k; public readonly SigKey ica;
        public readonly TbIbe tb; public readonly Bbh[] bbh = new Bbh[4];
        public sealed class Req
        {
            public byte[] id; public Fr[] td; public Cert[] cert; public G1[] mu; public byte[][] muB, tdB;
            public G1 sk; public GT M; public Fr r; public G2 c1; public GT c2;
            public BbhKey[][] sh = new BbhKey[4][]; public byte[][][] sh0B = new byte[4][][], sh1B = new byte[4][][];
            public BbhKey[] key = new BbhKey[4]; public BbhCt[] ct = new BbhCt[4]; public Fr[] rB;
        }
        public readonly Req[] pool = new Req[Pool];

        // current selection, refreshed once per round
        public int[] T; public Req R; public bool IntegerSet;
        public G1[] mu, u; public Fr[] td, rhoK, rhoN; public G1 y; public BbhKey[][] sh = new BbhKey[4][]; public Cert[] certs;

        public Fixture(Params pp, SigKey ica, int n, int k, string seed)
        {
            this.pp = pp; this.ica = ica; this.n = n; this.k = k; var rng = new Rng($"{seed}/fixture/{n}/{k}");
            var s = DkgKgc.Create(n, k, rng); RunDkg(pp, s); tb = new TbIbe(pp, n, k, ica); tb.Adopt(s);
            for (int c = 0; c < 4; c++)
            {
                bbh[c] = new Bbh(pp, Cfgs[c], n, k); var a = new Fr[k]; for (int l = 0; l < k; l++) a[l] = rng.Zp();
                bbh[c].Setup(a, rng.Zp(), rng.Zp()); bbh[c].Precompute(); sh[c] = new BbhKey[k];
            }
            for (int q = 0; q < Pool; q++) pool[q] = MakeReq(rng);
            mu = new G1[k]; u = new G1[k]; td = new Fr[k]; rhoK = new Fr[k]; rhoN = new Fr[n]; certs = new Cert[k];
            Select(new Rng("first"), 0);
        }
        public static void RunDkg(Params pp, DkgKgc[] s)
        {
            foreach (var x in s) { x.Commit(pp); x.Shares(); } DkgKgc.Deliver(s);
            foreach (var x in s) { if (!x.VerifyShares(pp, s)) throw new Exception("DKG share rejected"); x.Publish(pp, s); }
        }
        public static G1 Via(G1 x, byte[] b) { O.Ser(b, x); G1 y = default; if (!O.De(ref y, b)) throw new Exception("G1 round trip"); return y; }
        public static G2 Via(G2 x, byte[] b) { O.Ser(b, x); G2 y = default; if (!O.De(ref y, b)) throw new Exception("G2 round trip"); return y; }
        Req MakeReq(Rng rng)
        {
            var q = new Req { id = rng.Bytes(IdBytes), td = new Fr[n], cert = new Cert[n], mu = new G1[n], muB = new byte[n][], tdB = new byte[n][], r = rng.Zp(), rB = new Fr[n] };
            for (int i = 0; i < n; i++) { q.td[i] = rng.Zp(); q.rB[i] = rng.Zp(); q.cert[i] = new Cert(); q.muB[i] = new byte[48]; q.tdB[i] = new byte[32]; O.Ser(q.tdB[i], q.td[i]); }
            tb.IcaCert(q.cert, n, q.id, q.td);
            for (int i = 0; i < n; i++)
            {
                q.cert[i].u = Via(q.cert[i].u, q.cert[i].ub);
                if (!tb.IssueKey(ref q.mu[i], q.cert[i], i + 1)) throw new Exception("certificate rejected");
                q.mu[i] = Via(q.mu[i], q.muB[i]);
            }
            G1 g = default; Fr e = rng.Zp(); GT one = default; mclBn_pairing(ref one, pp.g, pp.gh); mclBnGT_pow(ref q.M, one, e);
            O.H1(ref g, q.id); mclBnG1_mul(ref q.sk, g, tb.MSK); q.sk = Via(q.sk, new byte[48]);
            tb.Encrypt(ref q.c1, ref q.c2, q.id, q.M, q.r); q.c1 = Via(q.c1, new byte[96]);
            for (int c = 0; c < 4; c++)
            {
                var b = bbh[c]; q.sh[c] = new BbhKey[n]; q.sh0B[c] = new byte[n][]; q.sh1B[c] = new byte[n][];
                for (int i = 0; i < n; i++)
                { b.Issue(ref q.sh[c][i], i + 1, q.id, q.rB[i]); q.sh[c][i] = Norm(b, q.sh[c][i], out q.sh0B[c][i], out q.sh1B[c][i]); }
                var T0 = new int[k]; var s0 = new BbhKey[k]; for (int a = 0; a < k; a++) { T0[a] = a + 1; s0[a] = q.sh[c][a]; }
                b.Combine(ref q.key[c], s0, T0); q.key[c] = Norm(b, q.key[c], out _, out _);
                b.Encrypt(ref q.ct[c], q.id, q.M, q.r);
                if (b.Bin1) q.ct[c].B1 = Via(q.ct[c].B1, new byte[48]); else q.ct[c].B2 = Via(q.ct[c].B2, new byte[96]);
                if (b.Cin1) q.ct[c].C1 = Via(q.ct[c].C1, new byte[48]); else q.ct[c].C2 = Via(q.ct[c].C2, new byte[96]);
            }
            return q;
        }
        static BbhKey Norm(Bbh b, BbhKey s, out byte[] b0, out byte[] b1)
        {
            BbhKey r = default; b0 = new byte[b.W0in1 ? 48 : 96]; b1 = new byte[b.W1in1 ? 48 : 96];
            if (b.W0in1) r.w0_1 = Via(s.w0_1, b0); else r.w0_2 = Via(s.w0_2, b0);
            if (b.W1in1) r.w1_1 = Via(s.w1_1, b1); else r.w1_2 = Via(s.w1_2, b1);
            return r;
        }
        /// <summary>Draws the reconstruction set of this round; every scheme then uses the same set.</summary>
        public void Select(Rng rng, int round) => Use(rng, rng.Subset(n, k), pool[round % Pool]);
        public void Use(Rng rng, int[] set, Req q)
        {
            T = set; R = q; IntegerSet = Shamir.IntegerSet(T);
            for (int a = 0; a < k; a++)
            {
                int i = T[a] - 1; mu[a] = R.mu[i]; u[a] = R.cert[i].u; td[a] = R.td[i]; certs[a] = R.cert[i]; rhoK[a] = rng.Bits128();
                for (int c = 0; c < 4; c++) sh[c][a] = R.sh[c][i];
            }
            for (int i = 0; i < n; i++) rhoN[i] = rng.Bits128();
            tb.Combine(ref y, mu, T);
        }
    }
}
