using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;

namespace TbibeBench
{
    static class Program
    {
        static readonly (int, int)[] NK = { (3, 2), (3, 3), (5, 3), (5, 5), (7, 4), (7, 7), (10, 5), (10, 10) };
        const string Usage = @"usage: TbibeBench <command> [options]
  test                 correctness and rejection tests
  bench                tests, then microbenchmarks and timings  (timing build)
  micro                microbenchmarks only, for comparing builds of mcl (timing build)
  count                tests, then operation counts             (counting build)
options:
  --out DIR            result directory (default results/<date>-<time>; must not exist yet or be empty)
  --rounds N           rounds per item (default 1000)      --slow-rounds N   rounds of set-up items (default 100)
  --seed S             seed of all inputs                   --core N          pin to this logical processor instead of the fastest";

        static int Main(string[] a)
        {
            CultureInfo.DefaultThreadCurrentCulture = CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
            if (a.Length == 0) { Console.WriteLine(Usage); return 2; }
            string Opt(string k, string d) { int i = Array.IndexOf(a, k); return i > 0 && i + 1 < a.Length ? a[i + 1] : d; }
            string seed = Opt("--seed", "TBIBE-2026"), cmd = a[0], dir = Opt("--out", Path.Combine("results", DateTime.Now.ToString("yyyy-MM-dd-HHmmss")));
            int rounds = int.Parse(Opt("--rounds", "1000")), slow = int.Parse(Opt("--slow-rounds", "100")), core = int.Parse(Opt("--core", "-1"));
            if (cmd is not ("test" or "bench" or "micro" or "count")) { Console.WriteLine(Usage); return 2; }
#if COUNT
            if (cmd is "bench" or "micro") { Console.WriteLine("This is the counting build. Use the timing build for 'bench' and 'micro'."); return 2; }
#else
            if (cmd == "count") { Console.WriteLine("This is the timing build. Build with -p:Count=true for 'count'."); return 2; }
#endif
            if (cmd == "bench" && Directory.Exists(dir) && File.Exists(Path.Combine(dir, "raw_timings.csv"))) { Console.WriteLine($"{dir} already holds timings; choose another --out."); return 2; }

            var sw = Stopwatch.StartNew(); Params.InitLibrary(); double init = sw.Elapsed.TotalMilliseconds; sw.Restart(); var pp = new Params(); double tables = sw.Elapsed.TotalMilliseconds;
            var ica = new SigKey(new Rng(seed + "/ica").Bytes(32)); var e17 = new Emura(pp, ica); e17.KeyGen(new Rng(seed + "/e17key").Zp()); e17.Precompute();
            if (cmd == "micro")
            {
                Directory.CreateDirectory(dir); Env.Collect(seed); Bench.PinToFastestCore(pp, core); var mb = new Bench(pp, null, e17, dir, seed); mb.Calibrate(Math.Min(rounds, 1000), 0); mb.WriteMicro(); Env.Save(dir); Console.WriteLine("written to " + dir); return 0;
            }
            var fx = new Fixture[NK.Length]; for (int i = 0; i < NK.Length; i++) fx[i] = new Fixture(pp, ica, NK[i].Item1, NK[i].Item2, seed);
            if (Tests.RunAll(pp, ica, fx, e17, seed) != 0) { Console.WriteLine("Tests failed; nothing was measured."); return 1; }
            if (cmd == "test") return 0;

            Directory.CreateDirectory(dir); var b = new Bench(pp, fx, e17, dir, seed);
            if (cmd == "count") { int bad = b.CountAll(); Sizes.Write(Path.Combine(dir, "sizes.csv"), fx, e17); Console.WriteLine("written to " + dir); return bad == 0 ? 0 : 1; }
            Env.Collect(seed); Env.D["library_init_ms"] = Math.Round(init, 3); Env.D["generator_tables_ms"] = Math.Round(tables, 3);
            Bench.PinToFastestCore(pp, core); b.Calibrate(200, rounds); b.Run(rounds, slow); Env.Save(dir); Console.WriteLine("written to " + dir); return 0;
        }
    }
}
