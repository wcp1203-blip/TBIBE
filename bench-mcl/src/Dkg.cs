// Pedersen (joint-Feldman) DKG, one polynomial and one round per KGC, commitments in G2.
// All KGCs are assumed to run the set-up as specified, as in the TB-IBE system model.
using System;
using static mcl.MCL;

namespace TbibeBench
{
    public sealed class DkgKgc
    {
        public readonly int n, k, id; public readonly Fr[] a; public readonly G2[] A; public readonly Fr[] outShare, inShare;
        public Fr SK; public G2 v, Y; public G1 w;
        public DkgKgc(int n, int k, int id) { this.n = n; this.k = k; this.id = id; a = new Fr[k]; A = new G2[k]; outShare = new Fr[n]; inShare = new Fr[n]; }
        public void Commit(Params pp) { for (int l = 0; l < k; l++) O.E2f(ref A[l], pp.Tgh, a[l]); }
        public void Shares() { for (int i = 1; i <= n; i++) Shamir.Eval(ref outShare[i - 1], a, k, i); }
        /// <summary>g2^{f_j(i)} = prod_l A_{j,l}^{i^l}, for every j other than this KGC.</summary>
        public bool VerifyShares(Params pp, DkgKgc[] all)
        {
            G2 l = default, r = default;
            for (int j = 0; j < n; j++)
            {
                if (j == id - 1) continue; var A = all[j].A;
                O.E2f(ref l, pp.Tgh, inShare[j]); r = A[k - 1];
                for (int q = k - 2; q >= 0; q--) { O.Small2(ref r, r, id); O.A2(ref r, r, A[q]); }
                if (mclBnG2_isEqual(l, r) != 1) return false;
            }
            return true;
        }
        /// <summary>SK_i, v_i = g2^{SK_i}, w_i = g1^{SK_i}, Y = prod_j A_{j,0}.</summary>
        public void Publish(Params pp, DkgKgc[] all)
        {
            SK = inShare[0]; Y = all[0].A[0];
            for (int j = 1; j < n; j++) { mclBnFr_add(ref SK, SK, inShare[j]); O.A2(ref Y, Y, all[j].A[0]); }
            O.E2f(ref v, pp.Tgh, SK); O.E1f(ref w, pp.Tg, SK);
        }
        public static DkgKgc[] Create(int n, int k, Rng r)
        {
            var s = new DkgKgc[n]; for (int i = 0; i < n; i++) s[i] = new DkgKgc(n, k, i + 1);
            Refresh(s, r); return s;
        }
        public static void Refresh(DkgKgc[] s, Rng r) { foreach (var x in s) for (int l = 0; l < x.k; l++) x.a[l] = r.Zp(); }
        /// <summary>Private delivery of the shares (no cryptographic cost here; channels are assumed).</summary>
        public static void Deliver(DkgKgc[] s) { foreach (var i in s) foreach (var j in s) i.inShare[j.id - 1] = j.outShare[i.id - 1]; }
    }
}
