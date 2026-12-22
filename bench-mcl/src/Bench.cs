using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using static mcl.MCL;

namespace TbibeBench
{
    /// <summary>Machine and run description, written to environment.json.</summary>
    public static class Env
    {
        public static readonly SortedDictionary<string, object> D = new(StringComparer.Ordinal);
        public static void Collect(string seed)
        {
            D["os"] = RuntimeInformation.OSDescription; D["architecture"] = RuntimeInformation.ProcessArchitecture.ToString(); D["dotnet"] = RuntimeInformation.FrameworkDescription;
            D["logical_processors"] = Environment.ProcessorCount; D["memory_bytes"] = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes; D["cpu"] = Cpu();
            D["mcl_version"] = "0x" + Native.mclBn_getVersion().ToString("x"); D["mcl_commit"] = "e9ca88cf92b2bd04551f57f5c8600c512ced0035"; D["libsodium_version"] = Marshal.PtrToStringAnsi(Native.sodium_version_string());
            D["curve"] = "BLS12-381"; D["signature"] = "Ed25519"; D["seed"] = seed; D["threads"] = 1; D["stopwatch_hz"] = Stopwatch.Frequency; D["started_utc"] = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            D["dst_g1"] = Params.DstG1; D["dst_g2"] = Params.DstG2; D["id_bytes"] = Fixture.IdBytes; D["tiered_compilation"] = AppContext.TryGetSwitch("System.Runtime.TieredCompilation", out bool tc) && tc;
            D["table_bytes_G1"] = Table1.Bytes; D["table_bytes_G2"] = Table2.Bytes; D["table_bytes_GT"] = TableT.Bytes; D["lines_bytes_per_G2_point"] = Lines.Bytes;
        }
        static string Cpu()
        {
            try
            {
                if (OperatingSystem.IsWindows()) return Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString", null)?.ToString()?.Trim();
                foreach (var l in File.ReadLines("/proc/cpuinfo")) if (l.StartsWith("model name")) return l.Substring(l.IndexOf(':') + 2);
            }
            catch (Exception e) { return "unknown: " + e.Message; }
            return "unknown";
        }
        public static void Save(string dir) => File.WriteAllText(Path.Combine(dir, "environment.json"), JsonSerializer.Serialize(D, new JsonSerializerOptions { WriteIndented = true }));
    }

    public sealed class Bench
    {
        readonly Params pp; readonly Fixture[] fx; readonly Emura e17; readonly string dir, seed; StreamWriter raw;
        public Bench(Params pp, Fixture[] fx, Emura e, string dir, string seed) { this.pp = pp; this.fx = fx; e17 = e; this.dir = dir; this.seed = seed; }
        static readonly double Ns = 1e9 / Stopwatch.Frequency;
        static double Median(double[] v, int n) { var c = new double[n]; Array.Copy(v, c, n); Array.Sort(c); return c[n / 2]; }
        static string Num(double x) => x.ToString("F2", CultureInfo.InvariantCulture);

        /// <summary>Runs on every logical processor in turn and keeps the fastest, so that hybrid CPUs use a performance core.</summary>
        public static void PinToFastestCore(Params pp, int forced)
        {
            var p = Process.GetCurrentProcess(); try { p.PriorityClass = ProcessPriorityClass.High; Env.D["priority"] = "High"; } catch (Exception e) { Env.D["priority"] = "unchanged: " + e.Message; }
            int cores = Math.Min(Environment.ProcessorCount, 64), best = -1; double bt = double.MaxValue; var per = new List<double>(); Fr x = new Rng("core").Zp(); G1 r = default; long full = p.ProcessorAffinity.ToInt64();
            if (forced >= 0) best = forced;
            else for (int c = 0; c < cores; c++)
            {
                if (((full >> c) & 1) == 0) { per.Add(-1); continue; }
                p.ProcessorAffinity = (IntPtr)(1L << c); System.Threading.Thread.Sleep(5); var v = new double[300]; for (int i = 0; i < 300; i++) { long s = Stopwatch.GetTimestamp(); for (int j = 0; j < 4; j++) mclBnG1_mul(ref r, pp.g, x); v[i] = (Stopwatch.GetTimestamp() - s) * Ns / 4; }
                double m = Median(v, 300); per.Add(Math.Round(m, 1)); if (m < bt) { bt = m; best = c; }
            }
            // Among equally fast processors, avoid 0 and 1, which usually serve interrupts.
            if (forced < 0) for (int c = 2; c < per.Count; c++) if (per[c] > 0 && per[c] <= bt * 1.03) { best = c; break; }
            p.ProcessorAffinity = (IntPtr)(1L << best); Env.D["pinned_core"] = best; Env.D["core_probe_G1_mul_ns"] = per;
        }

        // ---- microbenchmarks ---------------------------------------------------------------
        sealed record Mb(string Op, int Inner, Action Run) { public double[] V; }
        List<Mb> Micro()
        {
            var r = new Rng(seed + "/micro"); Fr a = r.Zp(), b = r.Zp(), z = default; G1 g = default, p = default, q = default, s = default; G2 h = default, u = default, v = default, w = default; GT t = default, f = default, f2 = default;
            mclBnG1_mul(ref p, pp.g, r.Zp()); mclBnG1_mul(ref q, pp.g, r.Zp()); mclBnG1_mul(ref s, pp.g, r.Zp()); mclBnG2_mul(ref u, pp.gh, r.Zp()); mclBnG2_mul(ref v, pp.gh, r.Zp()); mclBnG2_mul(ref w, pp.gh, r.Zp());
            p = Fixture.Via(p, new byte[48]); q = Fixture.Via(q, new byte[48]); s = Fixture.Via(s, new byte[48]); u = Fixture.Via(u, new byte[96]); v = Fixture.Via(v, new byte[96]); w = Fixture.Via(w, new byte[96]);
            Lines lu = new(u), lv = new(v), lw = new(w), tmp = new(); mclBn_millerLoop(ref f, p, u); mclBn_finalExp(ref t, f); var tk = new TableT(t); GT gt2 = t; mclBnGT_sqr(ref gt2, gt2);
            var xs = new G1[24]; var ys = new G2[24]; var es = new Fr[24]; var sh = new Fr[24]; for (int i = 0; i < 24; i++) { mclBnG1_mul(ref xs[i], pp.g, r.Zp()); xs[i] = Fixture.Via(xs[i], new byte[48]); mclBnG2_mul(ref ys[i], pp.gh, r.Zp()); ys[i] = Fixture.Via(ys[i], new byte[96]); es[i] = r.Zp(); sh[i] = r.Bits128(); }
            G1 jac1 = default; mclBnG1_dbl(ref jac1, p); G2 jac2 = default; mclBnG2_dbl(ref jac2, u); byte[] id = r.Bytes(32), b48 = new byte[48], b96 = new byte[96], bT = new byte[576], b32 = new byte[32], sig = new byte[64]; O.Ser(b48, p); O.Ser(b96, u); O.Ser(bT, t); O.Ser(b32, a);
            byte[] o48 = new byte[48], o96 = new byte[96], oT = new byte[576]; var ka = e17.ica; O.Sign(sig, b48, 48, ka.sk); var seedB = r.Bytes(32); Fr hz = default; SigKey sk0 = new(seedB);
            var L = new List<Mb> {
                new("empty_call", 2000, () => { for (int i = 0; i < 1; i++) mclBn_getFrByteSize(); }),
                new("Zmul", 1000, () => O.ZMul(ref z, a, b)), new("Zinv", 100, () => O.ZInv(ref z, a)),
                new("A1", 200, () => O.A1(ref g, jac1, q)), new("A2", 100, () => O.A2(ref h, jac2, v)), new("AT", 100, () => O.TMul(ref f2, t, gt2)), new("e1", 50, () => O.Small1(ref g, jac1, 7)), new("e2", 30, () => O.Small2(ref h, jac2, 7)),
                new("E1", 2, () => O.E1(ref g, p, a)), new("E2", 1, () => O.E2(ref h, u, a)), new("E1f", 5, () => O.E1f(ref g, pp.Tg, a)), new("E2f", 3, () => O.E2f(ref h, pp.Tgh, a)), new("ET_general", 1, () => mclBnGT_pow(ref f2, t, a)), new("ETf", 1, () => O.ETf(ref f2, tk, a)),
                new("Norm1", 20, () => { g = jac1; O.Norm1(ref g); }), new("Norm2", 20, () => { h = jac2; O.Norm2(ref h); }), new("H1", 2, () => O.H1(ref g, id)), new("H2", 1, () => O.H2(ref h, id)), new("P", 2, () => O.P(tmp, u)), new("FE", 1, () => { f2 = f; O.FE(ref f2); }),
                new("ML(1,0)", 1, () => O.ML10(ref f2, p, u)), new("ML(0,1)", 1, () => O.ML01(ref f2, p, lu)), new("ML(0,2)", 1, () => O.ML02(ref f2, p, lu, q, lv)), new("ML(1,1)", 1, () => O.ML11(ref f2, p, u, q, lv)), new("ML(2,0)", 1, () => O.ML20(ref f2, p, u, q, v)),
                new("Sign", 2, () => O.Sign(sig, b48, 48, ka.sk)), new("Vrfy", 1, () => O.Verify(sig, b48, 48, ka.pk)), new("SKG", 2, () => Native.crypto_sign_seed_keypair(sk0.pk, sk0.sk, seedB)), new("hash_id_to_Zp", 50, () => Bbh.HashId(ref hz, id)),
                new("ser_G1", 20, () => O.Ser(o48, jac1)), new("ser_G2", 20, () => O.Ser(o96, jac2)), new("ser_GT", 20, () => O.Ser(oT, t)), new("deser_Zp", 100, () => O.De(ref z, b32)), new("deser_G1", 1, () => O.De(ref g, b48)), new("deser_G2", 1, () => O.De(ref h, b96)), new("deser_GT", 1, () => O.De(ref f2, bT)) };
            foreach (Split how in Enum.GetValues<Split>()) { L.Add(new($"ML(1,2)/{how}", 1, () => O.Raw12(how, ref f2, p, u, q, v, lv, s, w, lw))); L.Add(new($"ML(2,1)/{how}", 1, () => O.Raw21(how, ref f2, p, u, q, v, s, w, lw))); }
            foreach (int k in new[] { 2, 3, 4, 5, 6, 7, 8, 10, 14, 20 }) { int m = k; L.Add(new($"M1({m})", 1, () => O.M1(ref g, xs, es, m))); L.Add(new($"M1s({m})", 1, () => O.M1(ref g, xs, sh, m))); if (m <= 10) { L.Add(new($"M2({m})", 1, () => O.M2(ref h, ys, es, m))); L.Add(new($"M2s({m})", 1, () => O.M2(ref h, ys, sh, m))); } if (m >= 3 && m != 14 && m != 20) L.Add(new($"ML({m},0)", 1, () => O.MLVec(ref f2, xs, ys, m))); }
            var t1 = new Table1(); var t2 = new Table2(); L.Add(new("Tab1", 1, () => O.Tab1(t1, p))); L.Add(new("Tab2", 1, () => O.Tab2(t2, u))); L.Add(new("ML(11,0)", 1, () => O.MLVec(ref f2, xs, ys, 11))); L.Add(new("E1s", 2, () => O.E1(ref g, p, sh[0]))); return L;
        }
        static void Sample(Mb m, int i, bool keep) { long s = Stopwatch.GetTimestamp(); for (int j = 0; j < m.Inner; j++) m.Run(); long e = Stopwatch.GetTimestamp(); if (keep) m.V[i] = (e - s) * Ns / m.Inner; }
        List<Mb> micro; int mbCount;
        /// <summary>
        /// Selects the fastest way to build ML(1,2) and ML(2,1) on this machine. In a full run the primitives are then
        /// sampled once per round, next to the items, so that slow drifts of the machine affect both alike.
        /// </summary>
        public void Calibrate(int samples, int capacity)
        {
            micro = Micro(); foreach (var m in micro) { m.V = new double[Math.Max(samples, capacity)]; for (int i = 0; i < 50; i++) Sample(m, 0, false); }
            var rng = new Rng(seed + "/micro-order"); mbCount = 0; for (int i = 0; i < samples; i++) MicroRound(rng);
            var med = new Dictionary<string, double>(); foreach (var m in micro) med[m.Op] = Median(m.V, mbCount);
            Split Best(string op) { Split b = default; double t = double.MaxValue; foreach (Split h in Enum.GetValues<Split>()) if (med[$"{op}/{h}"] < t) { t = med[$"{op}/{h}"]; b = h; } return b; }
            O.Split12 = Best("ML(1,2)"); O.Split21 = Best("ML(2,1)"); Env.D["split_ML(1,2)"] = O.Split12.ToString(); Env.D["split_ML(2,1)"] = O.Split21.ToString();
            foreach (var (gen, fix) in new[] { ("E1", "E1f"), ("E2", "E2f"), ("ET_general", "ETf") }) { Env.D[$"fixed_base_faster_{fix}"] = med[fix] < med[gen]; if (med[fix] >= med[gen]) Console.WriteLine($"WARNING: {fix} is not faster than {gen} on this machine"); }
        }
        void MicroRound(Rng rng) { foreach (int j in Perm(rng, micro.Count)) Sample(micro[j], mbCount, true); mbCount++; }
        public void WriteMicro()
        {
            using var w = new StreamWriter(Path.Combine(dir, "microbench.csv")); w.Write("op,samples,inner,median_ns,q1_ns,q3_ns\n");
            foreach (var m in micro) { var v = new double[mbCount]; Array.Copy(m.V, v, mbCount); Array.Sort(v); w.Write($"\"{m.Op}\",{mbCount},{m.Inner},{Num(v[mbCount / 2])},{Num(v[mbCount / 4])},{Num(v[mbCount * 3 / 4])}\n"); }
        }
        static int[] Perm(Rng r, int n) { var a = new int[n]; for (int i = 0; i < n; i++) a[i] = i; for (int i = n - 1; i > 0; i--) { int j = r.Int(i + 1); (a[i], a[j]) = (a[j], a[i]); } return a; }

        // ---- main measurement ----------------------------------------------------------------
        void Select(int round) { foreach (var f in fx) f.Select(new Rng($"{seed}/set/{round}/{f.n}/{f.k}"), round); }
        static bool Execute(Item it) { bool ok = true; for (int j = 0; j < it.Inner; j++) ok &= it.Run(); return ok; }
        static string Set(Item it) => it.N == 0 ? "" : string.Join(" ", it.Fx.T);

        public void Run(int rounds, int slowRounds)
        {
            var items = Items.Build(fx, e17, pp); raw = new StreamWriter(Path.Combine(dir, "raw_timings.csv")); raw.Write("round,order,scheme,config,level,n,k,role,phase,set,integer_lagrange,gc,inner,ns\n");
            WarmUp(items);
            System.Runtime.GCSettings.LatencyMode = System.Runtime.GCLatencyMode.SustainedLowLatency; GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
            var order = new Rng(seed + "/order"); var mo = new Rng(seed + "/micro-order2"); mbCount = 0; var dkg = fx.Length; var t0 = Stopwatch.StartNew(); int bad = 0;
            slowRounds = Math.Min(slowRounds, rounds); var t = new (long, bool, bool)[items.Count];
            for (int r = 0; r < rounds; r++)
            {
                // Set-up items run in slowRounds rounds spread evenly over the whole measurement.
                bool slowNow = (long)r * slowRounds / rounds != (long)(r - 1) * slowRounds / rounds || r == 0;
                Select(r); var p = Perm(order, items.Count);
                foreach (int i in p)
                {
                    var it = items[i]; if (it.Slow && !slowNow) continue; it.Prep?.Invoke();
                    int g = GC.CollectionCount(0); long s = Stopwatch.GetTimestamp(); bool ok = Execute(it); long e = Stopwatch.GetTimestamp(); t[i] = (e - s, GC.CollectionCount(0) != g, ok); if (!ok) bad++;
                }
                if (bad > 0) throw new Exception("a measured operation returned a wrong result");
                for (int o = 0; o < p.Length; o++)
                {
                    var it = items[p[o]]; if (it.Slow && !slowNow) continue; var (dt, gc, _) = t[p[o]];
                    raw.Write($"{r},{o},{it.Scheme},{it.Cfg},{it.Level},{it.N},{it.K},{it.Role},{it.Phase},{Set(it)},{(it.N == 0 ? "" : it.Fx.IntegerSet ? "1" : "0")},{(gc ? 1 : 0)},{it.Inner},{Num(dt * Ns / it.Inner)}\n");
                }
                MicroRound(mo);
                if (slowNow) foreach (int i in Perm(order, dkg * 3)) DkgRound(r, fx[i / 3], i % 3);
                if (r == 0 || (r + 1) % 50 == 0) { raw.Flush(); Console.WriteLine($"round {r + 1}/{rounds}, {t0.Elapsed:hh\\:mm\\:ss}"); }
            }
            raw.Dispose(); WriteMicro(); Env.D["rounds"] = rounds; Env.D["slow_rounds"] = Math.Min(slowRounds, rounds); Env.D["measured_seconds"] = Math.Round(t0.Elapsed.TotalSeconds); Env.D["split_note"] = "ML(1,2) and ML(2,1) use the fastest assembly found by the microbenchmark";
        }
        /// <summary>At least 50 runs per item, then until three consecutive batches of 10 agree within 2 percent (at most 500 runs).</summary>
        void WarmUp(List<Item> items)
        {
            Select(0); var w = new SortedDictionary<string, int>(StringComparer.Ordinal); int capped = 0; var v = new double[10];
            foreach (var it in items)
            {
                double m1 = 0, m2 = 0; int runs = 0, max = it.Slow ? 60 : 500;
                while (true)
                {
                    for (int i = 0; i < 10; i++) { it.Prep?.Invoke(); long s = Stopwatch.GetTimestamp(); if (!Execute(it)) throw new Exception("wrong result: " + it.Key); v[i] = Stopwatch.GetTimestamp() - s; }
                    runs += 10; double m = Median(v, 10), hi = Math.Max(m, Math.Max(m1, m2)), lo = Math.Min(m, Math.Min(m1, m2)); if (runs >= 50 && hi <= lo * 1.02) break; m1 = m2; m2 = m; if (runs >= max) { capped++; break; }
                }
                w[it.Key] = runs;
            }
            using (var f = new StreamWriter(Path.Combine(dir, "warmup.csv"))) { f.Write("item,runs\n"); foreach (var x in w) f.Write($"{x.Key},{x.Value}\n"); }
            Env.D["warmup_items_at_cap"] = capped; Env.D["items"] = items.Count;
            foreach (var f in fx) for (int q = 0; q < 3; q++) DkgRound(-1, f, q);
        }
        /// <summary>One complete DKG. which: 0 TB-IBE, 1 BBH placement C, 2 BBH placement D. Rows: sum over all KGCs, and one KGC.</summary>
        void DkgRound(int round, Fixture f, int which)
        {
            int n = f.n, k = f.k; var rng = new Rng($"{seed}/dkg/{round}/{n}/{k}/{which}"); (string, Action<int>, SortedDictionary<string, int>)[] ph;
            if (which == 0) { var s = DkgKgc.Create(n, k, rng); ph = Items.TbDkg(pp, s); } else { var s = BbhDkgKgc.Create(which == 1 ? 'C' : 'D', n, k, rng); ph = Items.BbhDkg(pp, s, k); }
            int one = (Math.Max(round, 0) + n - 1) % n; string sc = which == 0 ? "TBIBE,-" : which == 1 ? "BBH+DKG,C" : "BBH+DKG,D";
            for (int q = 0; q < ph.Length; q++)
            {
                double sum = 0, single = 0; int g = GC.CollectionCount(0);
                int inner = q == 1 ? 50 : 1;      // evaluating the polynomial takes only about a microsecond
                for (int i = 0; i < n; i++) { long s = Stopwatch.GetTimestamp(); for (int j = 0; j < inner; j++) ph[q].Item2(i); double d = (Stopwatch.GetTimestamp() - s) * Ns / inner; sum += d; if (i == one) single = d; }
                if (round < 0) continue; int gc = GC.CollectionCount(0) != g ? 1 : 0;
                raw.Write($"{round},-1,{sc},0,{n},{k},all_kgcs,{ph[q].Item1},,,{gc},{inner},{Num(sum)}\n{round},-1,{sc},0,{n},{k},one_kgc,{ph[q].Item1},{one + 1},,{gc},{inner},{Num(single)}\n");
            }
        }

        // ---- operation counts ------------------------------------------------------------------
        /// <summary>Counting build only: runs every item once and compares with the formula. Returns the number of mismatches.</summary>
        public int CountAll()
        {
            int bad = 0, total = 0; using var w = new StreamWriter(Path.Combine(dir, "op_counts.csv")); w.Write("scheme,config,level,n,k,role,phase,op,measured,formula\n");
            void Compare(string head, SortedDictionary<string, int> ex)
            {
                var names = new SortedSet<string>(ex.Keys, StringComparer.Ordinal); names.UnionWith(O.N.Keys); total++; bool same = true;
                foreach (var o in names) { O.N.TryGetValue(o, out int a); ex.TryGetValue(o, out int b); same &= a == b; w.Write($"{head},\"{o}\",{a},{b}\n"); }
                if (!same) { bad++; Console.WriteLine("COUNT MISMATCH " + head); foreach (var o in names) { O.N.TryGetValue(o, out int a); ex.TryGetValue(o, out int b); if (a != b) Console.WriteLine($"   {o}: measured {a}, formula {b}"); } }
            }
            var items = Items.Build(fx, e17, pp); Select(0);
            foreach (var it in items) { it.Prep?.Invoke(); O.Reset(); if (!it.Run()) throw new Exception("wrong result: " + it.Key); Compare($"{it.Scheme},{it.Cfg},{it.Level},{it.N},{it.K},{it.Role},{it.Phase}", it.Expect); }
            foreach (var f in fx) for (int q = 0; q < 3; q++)
            {
                var rng = new Rng($"count/{f.n}/{f.k}/{q}"); (string, Action<int>, SortedDictionary<string, int>)[] ph;
                if (q == 0) { var s = DkgKgc.Create(f.n, f.k, rng); ph = Items.TbDkg(pp, s); } else { var s = BbhDkgKgc.Create(q == 1 ? 'C' : 'D', f.n, f.k, rng); ph = Items.BbhDkg(pp, s, f.k); }
                for (int x = 0; x < ph.Length; x++) { for (int i = 0; i < f.n; i++) { O.Reset(); ph[x].Item2(i); if (i == 0) Compare($"{(q == 0 ? "TBIBE,-" : q == 1 ? "BBH+DKG,C" : "BBH+DKG,D")},0,{f.n},{f.k},one_kgc,{ph[x].Item1}", ph[x].Item3); } }
            }
            Console.WriteLine($"operation counts: {total - bad} of {total} items equal the formula"); return bad;
        }
    }
}
