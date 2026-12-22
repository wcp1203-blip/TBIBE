"""Summaries, ratio tests, consistency checks and figures from one result folder.

    python scripts/analyze.py results/<run> [--boot 2000]

Reads raw_timings.csv, microbench.csv, sizes.csv, op_counts.csv and environment.json.
Needs numpy and matplotlib only. Every number it writes is computed from those files.
"""
import argparse, csv, json, re
from collections import defaultdict
from pathlib import Path

import numpy as np

NK = [(3, 2), (3, 3), (5, 3), (5, 5), (7, 4), (7, 7), (10, 5), (10, 10)]
CFG = "ABCD"
LOW, HIGH = 0.90, 1.11          # fixed before any data were seen (decision rule D6 of the plan)


class Data:
    """times[key] is an array over rounds; key = (scheme, config, level, n, k, role, phase)."""

    def __init__(self, folder):
        self.dir = Path(folder)
        t = defaultdict(dict); self.integer = {}; gc = defaultdict(int)
        with open(self.dir / "raw_timings.csv", newline="") as f:
            for r in csv.DictReader(f):
                key = (r["scheme"], r["config"], int(r["level"]), int(r["n"]), int(r["k"]), r["role"], r["phase"])
                i = int(r["round"]); t[key][i] = float(r["ns"]); gc[key] += int(r["gc"])
                if r["integer_lagrange"]:
                    self.integer[(int(r["n"]), int(r["k"]), i)] = r["integer_lagrange"] == "1"
        self.times = {k: np.array([v[i] for i in sorted(v)]) for k, v in t.items()}; self.gc = gc
        self.env = json.loads((self.dir / "environment.json").read_text(encoding="utf-8"))
        self.micro = {r["op"]: float(r["median_ns"]) for r in csv.DictReader(open(self.dir / "microbench.csv", newline=""))}
        self.rounds = max(len(v) for v in self.times.values())

    def __call__(self, scheme, phase, role, cfg="-", level=0, n=0, k=0):
        return self.times[(scheme, cfg, level, n, k, role, phase)]


# ---------------------------------------------------------------- composites, added within a round
def kgc_draws(x, k, how):
    """k KGC measurements from k different rounds, combined by sum (sequential) or maximum (parallel)."""
    return how(np.stack([np.roll(x, s) for s in range(k)]), axis=0)


def e17_user(d, check, deser=True):
    x = d("E17", "unblind", "user").copy()
    if check: x += d("E17", "key_check", "user")
    if deser: x += d("E17", "deser_response", "user") + d("E17", "deser_cert", "user")
    return x


def tb_user(d, n, k, level, binding, deser=True):
    """User side of one key retrieval. binding: '5a' every retrieval, '5b' none here (one-off), '5c' batch of n every retrieval."""
    g = lambda p, l=0, role="user": d("TBIBE", p, role, level=l, n=n, k=k)
    x = g("combine").copy()
    if level == 1:
        x += g("unblind", 1) + (g("share_check_and_5a", 1) if binding == "5a" else g("share_check", 1))
    else:
        msm, tab = g("unblind", 1), g("unblind", 2)
        x += (tab if np.median(tab) < np.median(msm) else msm) + g("share_check", 2)
        if binding == "5a": x += g("binding_5a", 2)
    if binding == "5c": x += g("binding_5c", role="verifier")
    if deser: x += g("deser_cert") + g("deser_shares")
    return x


def bbh_user(d, c, n, k, level, deser=True):
    x = d("BBH", "prepare_F", "user", c) + d("BBH", "share_check", "user", c, level, n, k) + d("BBH", "combine", "user", c, 0, n, k)
    return x + d("BBH", "deser_shares", "user", c, 0, n, k) if deser else x


def kgc(d, scheme, cfg="-", deser=True):
    if scheme == "BBH": return d("BBH", "issue", "KGC", cfg)
    x = d(scheme, "issue_verify", "KGC") + d(scheme, "issue_exp", "KGC")
    return x + d(scheme, "deser_request", "KGC") if deser else x


def ica(d, n=0, k=0): return d("TBIBE", "cert_k", "ICA", n=n, k=k) if n else d("E17", "cert", "ICA")


def setup_total(d, scheme, n, k, cfg="-"):
    if scheme == "BBH": return d("BBH", "setup", "dealer", cfg, 0, n, k)
    return sum(d(scheme, p, "all_kgcs", cfg, 0, n, k) for p in ("dkg_commit", "dkg_shares", "dkg_verify", "dkg_publish"))


# ---------------------------------------------------------------- statistics
def q(x): return np.percentile(x, [50, 25, 75])


def ratio(a, b, boot, rng):
    """Ratio of medians with a 95 percent bootstrap interval; rounds are resampled jointly."""
    m = min(len(a), len(b)); a, b = a[:m], b[:m]; out = np.empty(boot)
    for s in range(0, boot, 200):
        i = rng.integers(0, m, (min(200, boot - s), m)); out[s:s + len(i)] = np.median(a[i], axis=1) / np.median(b[i], axis=1)
    return np.median(a) / np.median(b), *np.percentile(out, [2.5, 97.5])


def verdict(lo, hi, allow_similar):
    if hi < LOW: return "faster"
    if lo > HIGH: return "slower"
    if allow_similar and LOW <= lo and hi <= HIGH: return "similar"
    return "no conclusion"


def table(path, head, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(head); w.writerows(rows)


def md(head, rows): return "\n".join(["| " + " | ".join(head) + " |", "|" + " --- |" * len(head)] + ["| " + " | ".join(map(str, r)) + " |" for r in rows]) + "\n"


def us(x): return f"{x / 1000:.1f}"


def summaries(d):
    rows = []
    def add(key, x, subset):
        m, a, b = q(x); rows.append([*key, subset, len(x), f"{m:.1f}", f"{a:.1f}", f"{b:.1f}", int(np.sum((x > b + 3 * (b - a)) | (x < a - 3 * (b - a)))), d.gc[key] if subset == "all" else ""])
    for key in sorted(d.times):
        x = d.times[key]; add(key, x, "all"); n, k, phase = key[3], key[4], key[6]
        if n > k and phase in ("combine", "lagrange", "combine_unblind_merged"):
            flag = np.array([d.integer[(n, k, i)] for i in range(len(x))])
            if flag.any(): add(key, x[flag], "integer_lagrange")
            if (~flag).any(): add(key, x[~flag], "other_sets")
    table(d.dir / "summary.csv", ["scheme", "config", "level", "n", "k", "role", "phase", "subset", "samples", "median_ns", "q1_ns", "q3_ns", "outliers_3iqr", "gc_flagged"], rows)


def composites(d):
    rows = []
    def add(name, scheme, cfg, level, n, k, variant, x): m, a, b = q(x); rows.append([name, scheme, cfg, level, n, k, variant, f"{m:.1f}", f"{a:.1f}", f"{b:.1f}"])
    for chk in (False, True):
        for ds in (True, False): add("user_extraction", "E17", "-", "", "", "", ("with" if chk else "no") + "_key_check" + ("" if ds else "/no_deser"), e17_user(d, chk, ds))
        add("end_to_end", "E17", "-", "", "", "", ("with" if chk else "no") + "_key_check", ica(d) + kgc(d, "E17") + e17_user(d, chk))
    for n, k in NK:
        for lv in (1, 2):
            for b in ("5a", "5b", "5c"):
                for ds in (True, False): add("user_extraction", "TBIBE", "-", lv, n, k, b + ("" if ds else "/no_deser"), tb_user(d, n, k, lv, b, ds))
                for how, nm in ((np.sum, "sequential"), (np.max, "parallel")): add("end_to_end_" + nm, "TBIBE", "-", lv, n, k, b, ica(d, n, k) + kgc_draws(kgc(d, "TBIBE"), k, how) + tb_user(d, n, k, lv, b))
            for c in CFG:
                for ds in (True, False): add("user_extraction", "BBH", c, lv, n, k, "" if ds else "no_deser", bbh_user(d, c, n, k, lv, ds))
                for how, nm in ((np.sum, "sequential"), (np.max, "parallel")): add("end_to_end_" + nm, "BBH", c, lv, n, k, "", kgc_draws(kgc(d, "BBH", c), k, how) + bbh_user(d, c, n, k, lv))
        add("setup_all_parties", "TBIBE", "-", "", n, k, "", setup_total(d, "TBIBE", n, k)); add("one_off_binding", "TBIBE", "-", "", n, k, "5b", d("TBIBE", "binding_5b", "verifier", n=n, k=k)); add("one_off_binding", "TBIBE", "-", "", n, k, "5c", d("TBIBE", "binding_5c", "verifier", n=n, k=k))
        for c in CFG: add("setup_all_parties", "BBH", c, "", n, k, "dealer", setup_total(d, "BBH", n, k, c))
        for c in "CD": add("setup_all_parties", "BBH+DKG", c, "", n, k, "our extension", setup_total(d, "BBH+DKG", n, k, c))
    table(d.dir / "composites.csv", ["quantity", "scheme", "config", "level", "n", "k", "variant", "median_ns", "q1_ns", "q3_ns"], rows)


def ratios(d, boot):
    rng = np.random.default_rng(2026); rows = []
    def add(item, other, cfg, level, n, k, a, b, similar): r, lo, hi = ratio(a, b, boot, rng); rows.append([item, other, cfg, level, n, k, f"{r:.4f}", f"{lo:.4f}", f"{hi:.4f}", verdict(lo, hi, similar)])
    add("single_kgc", "E17", "-", "", "", "", kgc(d, "TBIBE"), kgc(d, "E17"), True)
    for p, role in (("encrypt", "owner"), ("decrypt", "user")): add(p, "E17", "-", "", "", "", d("TBIBE", p, role), d("E17", p, role), True)
    for c in CFG:
        add("single_kgc", "BBH", c, "", "", "", kgc(d, "TBIBE"), kgc(d, "BBH", c), False); add("encrypt", "BBH", c, "", "", "", d("TBIBE", "encrypt", "owner"), d("BBH", "encrypt", "owner", c), False)
        for tier in ("full", "ctcheck", "plain"): add("decrypt_vs_" + tier, "BBH", c, "", "", "", d("TBIBE", "decrypt", "user"), d("BBH", "decrypt_" + tier, "user", c), False)
        for lv in (1, 2):
            for n, k in NK:
                for b in ("5a", "5b", "5c"): add("user_extraction_" + b, "BBH", c, lv, n, k, tb_user(d, n, k, lv, b), bbh_user(d, c, n, k, lv), False)
    table(d.dir / "ratios.csv", ["item", "opponent", "config", "level", "n", "k", "ratio", "ci_low", "ci_high", "verdict"], rows); return rows


CALLS = {"E1f": 33, "E2f": 33, "ETf": 48, "e1": 5, "e2": 5}       # native calls inside one operation (typical); all others are one call


def consistency(d):
    """Microbenchmark x operation counts against the measured time, and the share of native-call overhead."""
    path = d.dir / "op_counts.csv"
    if not path.exists(): return None
    counts = defaultdict(dict)
    for r in csv.DictReader(open(path, newline="")): counts[(r["scheme"], r["config"], int(r["level"]), int(r["n"]), int(r["k"]), r["role"], r["phase"])][r["op"]] = int(r["measured"])
    rows = []; m = dict(d.micro)
    for name in ("ML(1,2)", "ML(2,1)"): m[name] = m[f"{name}/{d.env['split_' + name]}"]
    for key, ops in sorted(counts.items()):
        if key not in d.times: continue
        x = d.times[key]
        if key[6] in ("combine", "lagrange", "combine_unblind_merged") and key[3] > key[4]:      # sets with full-length coefficients
            x = x[[not d.integer[(key[3], key[4], i)] for i in range(len(x))]]
        t = float(np.median(x)); missing = [o for o in ops if o not in m]
        if missing: raise SystemExit(f"no microbenchmark for {missing}")
        pred = sum(c * m[o] for o, c in ops.items()); calls = sum(c * CALLS.get(o, 1) for o, c in ops.items()); share = calls * m["empty_call"] / t
        rows.append([*key, f"{t:.1f}", f"{pred:.1f}", f"{t / pred:.3f}", int(abs(t / pred - 1) > 0.15), calls, f"{100 * share:.2f}", int(share > 0.01)])
    table(d.dir / "consistency.csv", ["scheme", "config", "level", "n", "k", "role", "phase", "measured_ns", "predicted_ns", "measured_over_predicted", "differs_over_15pct", "native_calls_approx", "call_overhead_pct", "overhead_over_1pct"], rows); return rows


# ---------------------------------------------------------------- figures (black-and-white safe, IEEE single column)
def figures(d):
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.labelsize": 8, "legend.fontsize": 7, "xtick.labelsize": 7, "ytick.labelsize": 7, "pdf.fonttype": 42, "axes.spines.top": False, "axes.spines.right": False, "lines.linewidth": 1.0, "lines.markersize": 4})
    out = d.dir / "figures"; out.mkdir(exist_ok=True); inner = [x for x in NK if x[0] > x[1]]; full = [x for x in NK if x[0] == x[1]]; grey = "0.45"
    def save(fig, name): fig.savefig(out / f"{name}.pdf"); fig.savefig(out / f"{name}.png", dpi=300); plt.close(fig)
    ms = lambda x: float(np.median(x)) / 1e6

    def fig1(level, name):
        fig, ax = plt.subplots(figsize=(3.5, 3.1), layout="constrained")
        for lab, f, mk, ls, col in (("TB-IBE, check every time", lambda n, k: tb_user(d, n, k, level, "5a"), "o", "-", "k"), ("TB-IBE, check at set-up", lambda n, k: tb_user(d, n, k, level, "5b"), "s", "--", "k"), ("BBH, configuration C", lambda n, k: bbh_user(d, "C", n, k, level), "^", "-.", grey), ("BBH, configuration D", lambda n, k: bbh_user(d, "D", n, k, level), "v", ":", grey)):
            pts = sorted((k, ms(f(n, k))) for n, k in NK); ax.plot([p[0] for p in pts], [p[1] for p in pts], ls=ls, color=col); ax.plot([], [], marker=mk, ls=ls, color=col, label=lab)
            ax.plot([k for n, k in inner], [ms(f(n, k)) for n, k in inner], mk, color=col); ax.plot([k for n, k in full], [ms(f(n, k)) for n, k in full], mk, mfc="white", mec=col)
        ax.axhline(ms(e17_user(d, True)), color="0.6", ls=(0, (6, 2)), lw=0.8, label="E-17, with key check"); ax.axhline(ms(e17_user(d, False)), color="0.6", ls=(0, (1, 1)), lw=0.8, label="E-17, no key check")
        ax.set(xlabel="Threshold k  (filled: n > k, open: n = k)", ylabel="User key retrieval time (ms)", xticks=[2, 3, 4, 5, 7, 10]); ax.set_ylim(bottom=0); fig.legend(loc="outside lower center", ncols=2, frameon=False, handlelength=2.6, columnspacing=1.0); save(fig, name)

    def fig2(level, name, n=5, k=3):
        fig, ax = plt.subplots(figsize=(3.5, 3.1), layout="constrained"); N = np.unique(np.round(np.logspace(0, 4, 41)).astype(int)); s = lambda *x: sum(ms(v) for v in x)
        tb = lambda b: s(ica(d, n, k), tb_user(d, n, k, level, b)) + k * ms(kgc(d, "TBIBE")); tb0 = ms(setup_total(d, "TBIBE", n, k)); once = ms(d("TBIBE", "binding_5b", "verifier", n=n, k=k))
        curves = [("TB-IBE, check every time", tb0, tb("5a"), "-", "k"), ("TB-IBE, check at set-up", tb0 + once, tb("5b"), "--", "k")] + [(f"BBH, configuration {c}", ms(setup_total(d, "BBH", n, k, c)), ms(bbh_user(d, c, n, k, level)) + k * ms(kgc(d, "BBH", c)), ls, grey) for c, ls in (("C", "-."), ("D", ":"))]
        curves.append(("E-17, no key check", ms(d("E17", "setup", "KGC")), s(ica(d), kgc(d, "E17"), e17_user(d, False)), (0, (6, 2)), "0.6"))
        for lab, a, b, ls, col in curves: ax.plot(N, (a + b * N) / 1e3, ls=ls, color=col, label=lab)
        ax.set(xscale="log", yscale="log", xlabel=f"Number of users, (n,k) = ({n},{k})", ylabel="Cumulative computation (s)"); ax.set_xticks([1, 10, 100, 1000, 10000], ["1", "10", "100", "1k", "10k"]); fig.legend(loc="outside lower center", ncols=2, frameon=False, handlelength=2.6); save(fig, name)

    def rtt(name, n=5, k=3, level=2):
        fig, ax = plt.subplots(figsize=(3.5, 3.1), layout="constrained"); r = np.linspace(0, 50, 51); rows = []
        for lab, comp, trips, ls, col in (("TB-IBE, parallel", ica(d, n, k) + kgc_draws(kgc(d, "TBIBE"), k, np.max) + tb_user(d, n, k, level, "5b"), 2, "-", "k"), ("TB-IBE, sequential", ica(d, n, k) + kgc_draws(kgc(d, "TBIBE"), k, np.sum) + tb_user(d, n, k, level, "5b"), k + 1, "--", "k"),
                                          ("BBH D, parallel", kgc_draws(kgc(d, "BBH", "D"), k, np.max) + bbh_user(d, "D", n, k, level), 1, "-.", grey), ("BBH D, sequential", kgc_draws(kgc(d, "BBH", "D"), k, np.sum) + bbh_user(d, "D", n, k, level), k, ":", grey), ("E-17, no key check", ica(d) + kgc(d, "E17") + e17_user(d, False), 2, (0, (6, 2)), "0.6")):
            ax.plot(r, ms(comp) + trips * r, ls=ls, color=col, label=lab); rows.append([lab, n, k, level, f"{ms(comp):.4f}", trips])
        ax.set(xlabel=f"Assumed round-trip time (ms), (n,k) = ({n},{k})", ylabel="Estimated retrieval latency (ms)"); ax.set_ylim(bottom=0); fig.legend(loc="outside lower center", ncols=2, frameon=False, handlelength=2.6); save(fig, name)
        table(d.dir / "network_estimate.csv", ["scheme", "n", "k", "level", "measured_computation_ms", "round_trips (estimate = computation + round_trips x RTT)"], rows)
    fig1(2, "fig1_user_extraction"); fig1(1, "figS1_user_extraction_level1"); fig2(2, "fig2_cumulative_cost"); fig2(1, "figS2_cumulative_cost_level1"); rtt("figS3_network_estimate")


def report(d, rat, cons):
    e = d.env; L = ["# Results summary", "", "Generated by scripts/analyze.py. Times are medians in microseconds unless stated. No statement here goes beyond the files in this folder.", "", "## Environment", ""]
    L.append(md(["item", "value"], [[k, e[k]] for k in ("cpu", "os", "dotnet", "mcl_version", "libsodium_version", "pinned_core", "priority", "threads", "rounds", "slow_rounds", "seed", "split_ML(1,2)", "split_ML(2,1)", "warmup_items_at_cap") if k in e]))
    L += ["## One-party operations", "", md(["scheme", "single KGC (incl. deserialisation)", "encrypt", "decrypt"], [["E-17", us(np.median(kgc(d, "E17"))), us(np.median(d("E17", "encrypt", "owner"))), us(np.median(d("E17", "decrypt", "user")))], ["TB-IBE", us(np.median(kgc(d, "TBIBE"))), us(np.median(d("TBIBE", "encrypt", "owner"))), us(np.median(d("TBIBE", "decrypt", "user")))]] + [[f"BBH {c}", us(np.median(kgc(d, "BBH", c))), us(np.median(d("BBH", "encrypt", "owner", c))), " / ".join(us(np.median(d("BBH", "decrypt_" + t, "user", c))) for t in ("full", "ctcheck", "plain"))] for c in CFG]), "BBH decryption: as in the original / ciphertext check only / no checks.", ""]
    for lv in (2, 1):
        L += [f"## User key retrieval, precomputation level {lv} (incl. deserialisation)", "", md(["(n,k)", "TB-IBE 5a", "TB-IBE 5b", "TB-IBE 5c", "BBH A", "BBH B", "BBH C", "BBH D"], [[f"({n},{k})"] + [us(np.median(tb_user(d, n, k, lv, b))) for b in ("5a", "5b", "5c")] + [us(np.median(bbh_user(d, c, n, k, lv))) for c in CFG] for n, k in NK]), f"E-17: {us(np.median(e17_user(d, False)))} without and {us(np.median(e17_user(d, True)))} with the optional key check.", ""]
    L += ["5a: the user checks k commitments in every retrieval. 5b: checked once by another party, whose cost is one-off and not in this table. 5c: the user batch-checks all n in every retrieval.", "", "## Set-up, all parties", "", md(["(n,k)", "TB-IBE DKG", "5b, one-off", "BBH dealer C", "BBH dealer D", "BBH+DKG C (our extension)", "BBH+DKG D (our extension)"], [[f"({n},{k})", us(np.median(setup_total(d, "TBIBE", n, k))), us(np.median(d("TBIBE", "binding_5b", "verifier", n=n, k=k))), *[us(np.median(setup_total(d, "BBH", n, k, c))) for c in "CD"], *[us(np.median(setup_total(d, "BBH+DKG", n, k, c))) for c in "CD"]] for n, k in NK])]
    g = defaultdict(list)
    for r in rat: g[(r[0], r[1], r[2], r[3])].append(r)
    L += ["## Decision rule", "", f"Ratio = TB-IBE / opponent, 95 % bootstrap interval. Faster: upper bound < {LOW}. Slower: lower bound > {HIGH}. Similar (E-17 only): interval within [{LOW}, {HIGH}]. A general statement needs the same verdict for all eight (n,k).", "", md(["item", "opponent", "level", "ratio range", "verdicts", "same for all"], [[k[0], f"{k[1]} {k[2]}".replace(" -", ""), k[3], f"{min(float(x[6]) for x in v):.3f} to {max(float(x[6]) for x in v):.3f}", ", ".join(f"{sum(x[9] == s for x in v)} {s}" for s in ("faster", "similar", "no conclusion", "slower") if any(x[9] == s for x in v)), "yes" if len({x[9] for x in v}) == 1 else "no"] for k, v in g.items()])]
    slower = []
    for k, v in g.items():
        bad = [x for x in v if x[9] == "slower"]
        if bad: slower.append(f"- {k[0]} against {k[1]} {k[2]}".replace(" -", "", 0) + (f", level {k[3]}" if k[3] else "") + (f": {len(bad)} of {len(v)} settings" if len(v) > 1 else "") + f", ratio {min(float(x[6]) for x in bad):.2f} to {max(float(x[6]) for x in bad):.2f}")
    L += ["## Items where TB-IBE is slower", ""] + (slower or ["None by the rule above."]) + ["", "All individual ratios and intervals are in ratios.csv."] + [""]
    if cons:
        bad = [r for r in cons if r[10]]; over = [r for r in cons if r[13]]
        L += ["## Consistency of counts and times", "", f"{len(cons)} items compared; {len(bad)} differ by more than 15 % from (operation counts x microbenchmarks). The prediction leaves out serialisation, hashing of BBH identities, and the shorter exponents of integer Lagrange coefficients: for n = k all coefficients are integers, and for n > k some of them are even in the sets counted here, so 'combine' runs faster than predicted. Fixed-base operations read tables of 0.6 to 2.4 MB; a microbenchmark repeats them with the table in cache, the items do not, so short items built on tables can be slower than predicted.", "", md(["item", "measured", "predicted", "ratio"], [["/".join(map(str, r[:7])), us(float(r[7])), us(float(r[8])), r[9]] for r in bad]) if bad else "", f"Native-call overhead exceeds 1 % in {len(over)} items: " + (", ".join(sorted({f'{r[0]} {r[6]}' for r in over})) or "none") + ". See consistency.csv.", ""]
    out = [(k, d.gc[k]) for k in d.times if d.gc[k]]; L += ["## Garbage collection", "", f"Measurements during which a collection ran: {sum(v for _, v in out)}."]
    (d.dir / "results_summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("folder"); ap.add_argument("--boot", type=int, default=2000); a = ap.parse_args()
    data = Data(a.folder); summaries(data); composites(data); r = ratios(data, a.boot); c = consistency(data); figures(data); report(data, r, c); print("written to", a.folder)
