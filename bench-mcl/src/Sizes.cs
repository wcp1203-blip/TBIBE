using System.IO;
using static mcl.MCL;

namespace TbibeBench
{
    /// <summary>Lengths returned by the serialisers for real objects, with the number of elements of each kind.</summary>
    public static class Sizes
    {
        static readonly byte[] buf = new byte[1024];
        static int L(in G1 x) => (int)mclBnG1_serialize(buf, 1024, x); static int L(in G2 x) => (int)mclBnG2_serialize(buf, 1024, x);
        static int L(in GT x) => (int)mclBnGT_serialize(buf, 1024, x); static int L(in Fr x) => (int)mclBnFr_serialize(buf, 1024, x);
        public static void Write(string path, Fixture[] fx, Emura e)
        {
            using var w = new StreamWriter(path); w.Write("scheme,config,n,k,object,bytes,Zp,G1,G2,GT,signatures,sig_keys,id_strings\n");
            var q = fx[0].pool[0]; int z = L(q.r), a = L(q.sk), b = L(q.c1), t = L(q.c2), s = q.cert[0].sig.Length, vk = e.ica.pk.Length, id = q.id.Length;
            void R(string sc, char c, int n, int k, string o, int nz, int n1, int n2, int nt, int ns, int nv, int ni) => w.Write($"{sc},{c},{n},{k},{o},{nz * z + n1 * a + n2 * b + nt * t + ns * s + nv * vk + ni * id},{nz},{n1},{n2},{nt},{ns},{nv},{ni}\n");
            R("E17", '-', 0, 0, "public_params", 0, 1, 1, 0, 0, 1, 0); R("E17", '-', 0, 0, "private_key", 0, 1, 0, 0, 0, 0, 0); R("E17", '-', 0, 0, "ciphertext", 0, 0, 1, 1, 0, 0, 0);
            R("E17", '-', 0, 0, "user_to_ica", 0, 0, 0, 0, 0, 0, 1); R("E17", '-', 0, 0, "ica_to_user", 1, 1, 0, 0, 1, 0, 0); R("E17", '-', 0, 0, "user_to_kgc", 0, 1, 0, 0, 1, 0, 0); R("E17", '-', 0, 0, "kgc_to_user", 0, 1, 0, 0, 0, 0, 0); R("E17", '-', 0, 0, "extraction_total", 1, 3, 0, 0, 2, 0, 1);
            foreach (var f in fx)
            {
                int n = f.n, k = f.k;
                R("TBIBE", '-', n, k, "public_params", 0, n, n + 1, 0, 0, 1, 0); R("TBIBE", '-', n, k, "private_key", 0, 1, 0, 0, 0, 0, 0); R("TBIBE", '-', n, k, "ciphertext", 0, 0, 1, 1, 0, 0, 0);
                R("TBIBE", '-', n, k, "user_to_ica", 0, 0, 0, 0, 0, 0, 1); R("TBIBE", '-', n, k, "ica_to_user", k, k, 0, 0, k, 0, 0); R("TBIBE", '-', n, k, "user_to_kgc", 0, k, 0, 0, k, 0, 0); R("TBIBE", '-', n, k, "kgc_to_user", 0, k, 0, 0, 0, 0, 0); R("TBIBE", '-', n, k, "extraction_total", k, 3 * k, 0, 0, 2 * k, 0, 1);
                R("TBIBE", '-', n, k, "dkg_broadcast_per_kgc", 0, 1, k + 1, 0, 0, 0, 0); R("TBIBE", '-', n, k, "dkg_private_per_kgc", n - 1, 0, 0, 0, 0, 0, 0);
                foreach (var bb in f.bbh)
                {
                    char c = bb.cfg; int w1 = (bb.W0in1 ? 1 : 0) + (bb.W1in1 ? 1 : 0), c1 = (bb.Bin1 ? 1 : 0) + (bb.Cin1 ? 1 : 0), u1 = bb.Uin1 ? n : 0;
                    int p1 = 1 + (c != 'B' ? 1 : 0) + (bb.W0in1 ? 1 : 0), p2 = 1 + (c != 'A' ? 1 : 0) + (bb.W0in1 ? 0 : 1);   // g1 in both groups; h1; g2
                    R("BBH", c, n, k, "public_params", 0, p1 + u1, p2 + n - u1, 0, 0, 0, 0); R("BBH", c, n, k, "private_key", 0, w1, 2 - w1, 0, 0, 0, 0); R("BBH", c, n, k, "ciphertext", 0, c1, 2 - c1, 1, 0, 0, 0);
                    R("BBH", c, n, k, "user_to_kgc", 0, 0, 0, 0, 0, 0, k); R("BBH", c, n, k, "kgc_to_user", 0, k * w1, k * (2 - w1), 0, 0, 0, 0); R("BBH", c, n, k, "extraction_total", 0, k * w1, k * (2 - w1), 0, 0, 0, k);
                    if (c is 'C' or 'D') { bool C = c == 'C'; R("BBH+DKG", c, n, k, "dkg_broadcast_per_kgc", 0, C ? k + 2 : 2, C ? 2 : k + 2, 0, 0, 0, 0); R("BBH+DKG", c, n, k, "dkg_private_per_kgc", n - 1, 0, 0, 0, 0, 0, 0); }
                }
            }
        }
    }
}
