using System;
using System.Security.Cryptography;
using static mcl.MCL;

namespace TbibeBench
{
    /// <summary>Reproducible inputs: SHA-256 in counter mode over a fixed seed. For benchmark inputs only.</summary>
    public sealed class Rng
    {
        readonly byte[] block = new byte[32], one = new byte[64], half = new byte[32]; ulong ctr;
        public Rng(string seed) { SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(seed), block.AsSpan(0, 32)); }
        public void Fill(Span<byte> o)
        {
            Span<byte> h = stackalloc byte[32], m = stackalloc byte[40]; block.CopyTo(m);
            while (o.Length > 0)
            {
                BitConverter.TryWriteBytes(m.Slice(32), ctr++); SHA256.HashData(m, h);
                int c = Math.Min(32, o.Length); h.Slice(0, c).CopyTo(o); o = o.Slice(c);
            }
        }
        public Fr Zp() { Fr x = default; Fill(one.AsSpan(0, 32)); byte[] b = one; b[0] &= 0x3f; Set(ref x, b, 32); return x; }
        public Fr Bits128() { Fr x = default; Array.Clear(half); Fill(half.AsSpan(16, 16)); Set(ref x, half, 32); return x; }
        public byte[] Bytes(int n) { var b = new byte[n]; Fill(b); return b; }
        public int Int(int n) { Span<byte> b = stackalloc byte[8]; Fill(b); return (int)(BitConverter.ToUInt64(b) % (ulong)n); }
        /// <summary>Uniform k-subset of 1..n, sorted.</summary>
        public int[] Subset(int n, int k)
        {
            var a = new int[n]; for (int i = 0; i < n; i++) a[i] = i + 1;
            for (int i = 0; i < k; i++) { int j = i + Int(n - i); (a[i], a[j]) = (a[j], a[i]); }
            Array.Resize(ref a, k); Array.Sort(a); return a;
        }
        static unsafe void Set(ref Fr x, byte[] b, int n) { fixed (byte* p = b) Native.mclBnFr_setBigEndianMod(ref x, p, (ulong)n); }
    }

    public static class Shamir
    {
        public static Fr Int(int i) { Fr x = default; mclBnFr_setInt(ref x, i); return x; }
        /// <summary>f(i) by Horner: k-1 multiplications.</summary>
        public static void Eval(ref Fr y, Fr[] c, int k, int i)
        {
            Fr x = default, r = c[k - 1]; mclBnFr_setInt(ref x, i);
            for (int l = k - 2; l >= 0; l--) { O.ZMul(ref r, r, x); mclBnFr_add(ref r, r, c[l]); }
            y = r;
        }
        /// <summary>
        /// Delta_{i,T}(0) for all i in T, |T| = k >= 2: k(2k-3) multiplications and k inversions.
        /// The one routine is used by BBH and TB-IBE.
        /// </summary>
        public static void Lagrange(Fr[] delta, int[] T, int k)
        {
            Span<Fr> x = stackalloc Fr[k]; for (int a = 0; a < k; a++) mclBnFr_setInt(ref x[a], T[a]);
            for (int a = 0; a < k; a++)
            {
                Fr num = default, den = default, d = default; bool first = true;
                for (int b = 0; b < k; b++)
                {
                    if (b == a) continue;
                    mclBnFr_sub(ref d, x[b], x[a]);
                    if (first) { num = x[b]; den = d; first = false; }
                    else { O.ZMul(ref num, num, x[b]); O.ZMul(ref den, den, d); }
                }
                O.ZInv(ref den, den); O.ZMul(ref delta[a], num, den);
            }
        }
        /// <summary>True when every coefficient of T is an integer (its MSM scalars are then short).</summary>
        public static bool IntegerSet(int[] T)
        {
            foreach (int i in T)
            {
                long num = 1, den = 1; foreach (int j in T) if (j != i) { num *= j; den *= j - i; }
                if (num % den != 0) return false;
            }
            return true;
        }
    }

    /// <summary>Group constants shared by all schemes: generators, their tables, and the lines of the G2 generator.</summary>
    public sealed class Params
    {
        public G1 g; public G2 gh; public Table1 Tg; public Table2 Tgh; public Lines Lgh;
        public const string DstG1 = "TBIBE-BENCH-V01-CS01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_";
        public const string DstG2 = "TBIBE-BENCH-V01-CS01-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";
        public static void InitLibrary()
        {
            Init(BLS12_381); ETHmode(); G1setDst(DstG1); G2setDst(DstG2);
            Native.mclBn_verifyOrderG1(1); Native.mclBn_verifyOrderG2(1);
            if (Native.sodium_init() < 0) throw new Exception("sodium_init");
        }
        public Params()
        {
            // Standard BLS12-381 generators.
            g.SetStr("1 17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb 08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1", 16);
            gh.SetStr("1 024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8 13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e 0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801 0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be", 16);
            Tg = new Table1(g); Tgh = new Table2(gh); Lgh = new Lines(gh);
        }
    }

    public sealed class SigKey { public byte[] pk = new byte[32], sk = new byte[64]; public SigKey(byte[] seed) { O.SigKeyGen(pk, sk, seed); } }

    /// <summary>One certificate as the user holds it.</summary>
    public sealed class Cert { public G1 u; public byte[] ub = new byte[48], sig = new byte[64]; public Fr td; }
}
