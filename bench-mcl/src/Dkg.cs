// Pedersen (joint-Feldman) DKG, one polynomial and one round per KGC, commitments in G2.
// All KGCs are assumed to run the set-up as specified, as in the TB-IBE system model.
using System;
using static mcl.MCL;

namespace TbibeBench
{
    public sealed class DkgKgc
    {
        public readonly int n, k, id; public readonly Fr[] a; public readonly G2[] A; public readonly Fr[] outShare, inShare;
        public readonly G2[][] R; readonly byte[][] Ab, sb;             // R[j]: commitments received from KGC j+1; Ab, sb: outgoing bytes
        public Fr SK; public G2 v, Y; public G1 w;
        public DkgKgc(int n, int k, int id) { this.n = n; this.k = k; this.id = id; a = new Fr[k]; A = new G2[k]; outShare = new Fr[n]; inShare = new Fr[n];
            R = new G2[n][]; for (int j = 0; j < n; j++) R[j] = new G2[k]; Ab = Wire.Buf(k, 96); sb = Wire.Buf(n, 32); }
        public void Commit(Params pp) { for (int l = 0; l < k; l++) O.E2f(ref A[l], pp.Tgh, a[l]); }
        public void Shares() { for (int i = 1; i <= n; i++) Shamir.Eval(ref outShare[i - 1], a, k, i); }
        /// <summary>The broadcast (k commitments) and the n-1 private shares as bytes.</summary>
        public void Serialize() { for (int l = 0; l < k; l++) O.Ser(Ab[l], A[l]); for (int i = 0; i < n; i++) if (i != id - 1) O.Ser(sb[i], outShare[i]); }
        /// <summary>Reads the messages of the other KGCs; every commitment gets its subgroup check.</summary>
        public bool Receive(DkgKgc[] all)
        {
            bool ok = true;
            for (int j = 0; j < n; j++)
            {
                if (j == id - 1) { Array.Copy(A, R[j], k); inShare[j] = outShare[j]; continue; }
                for (int l = 0; l < k; l++) ok &= O.De(ref R[j][l], all[j].Ab[l]); ok &= O.De(ref inShare[j], all[j].sb[id - 1]);
            }
            return ok;
        }
        /// <summary>g2^{f_j(i)} = prod_l A_{j,l}^{i^l}, for every j other than this KGC.</summary>
        public bool VerifyShares(Params pp)
        {
            G2 l = default, r = default;
            for (int j = 0; j < n; j++)
            {
                if (j == id - 1) continue; var A = R[j];
                O.E2f(ref l, pp.Tgh, inShare[j]); r = A[k - 1];
                for (int q = k - 2; q >= 0; q--) { O.Small2(ref r, r, id); O.A2(ref r, r, A[q]); }
                if (mclBnG2_isEqual(l, r) != 1) return false;
            }
            return true;
        }
        /// <summary>SK_i, v_i = g2^{SK_i}, w_i = g1^{SK_i}, Y = prod_j A_{j,0}.</summary>
        public void Publish(Params pp)
        {
            SK = inShare[0]; Y = R[0][0];
            for (int j = 1; j < n; j++) { mclBnFr_add(ref SK, SK, inShare[j]); O.A2(ref Y, Y, R[j][0]); }
            O.E2f(ref v, pp.Tgh, SK); O.E1f(ref w, pp.Tg, SK);
        }
        public static DkgKgc[] Create(int n, int k, Rng r)
        {
            var s = new DkgKgc[n]; for (int i = 0; i < n; i++) s[i] = new DkgKgc(n, k, i + 1);
            Refresh(s, r); return s;
        }
        public static void Refresh(DkgKgc[] s, Rng r) { foreach (var x in s) for (int l = 0; l < x.k; l++) x.a[l] = r.Zp(); }
        /// <summary>All messages of the round. Private, authenticated channels are assumed; their cost is not included.</summary>
        public static void Deliver(DkgKgc[] s) { foreach (var x in s) x.Serialize(); foreach (var x in s) if (!x.Receive(s)) throw new Exception("DKG message"); }
    }

    static class Wire { public static byte[][] Buf(int count, int bytes) { var b = new byte[count][]; for (int i = 0; i < count; i++) b[i] = new byte[bytes]; return b; } }
}
