"""Summary tables of a second-revision run (revision2_run.sh): phase M (many client identities,
per-block compression, btrfs, TLS key-exchange groups, T5 under ML-DSA-87), phase W (10 Mbit/s links)
and phase L (long runs with memory and I/O counters).

Usage: python3 summarize2.py <results directory>
Standard library only. Means carry 95% confidence intervals from the t distribution.
"""
import csv
import glob
import json
import math
import os
import re
import statistics
import sys

CONDS = ["ecdsa", "mldsa44", "mldsa65", "mldsa87", "hybrid44"]


def order(conds):
    return sorted(conds, key=lambda c: (CONDS.index(c) if c in CONDS else 99, c))


def table(header, rows):
    w = [max(len(str(x)) for x in col) for col in zip(header, *rows)] if rows else [len(h) for h in header]
    line = lambda r: "  ".join(str(x).ljust(n) for x, n in zip(r, w))
    return "\n".join([line(header), line(["-" * n for n in w])] + [line(r) for r in rows])


def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def load(p):
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- t distribution (two-sided p, CI)
def betacf(a, b, x):
    qab, qap, qam = a + b, a + 1, a - 1
    c, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > 1e-300 else 1e-300)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > 1e-300 else 1e-300)
        c = 1 + aa / c if abs(c) > 1e-300 else 1e300
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > 1e-300 else 1e-300)
        c = 1 + aa / c if abs(c) > 1e-300 else 1e300
        de = d * c
        h *= de
        if abs(de - 1) < 1e-12:
            break
    return h


def ibeta(a, b, x):
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lb = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(lb) * betacf(a, b, x) / a
    return 1 - math.exp(lb) * betacf(b, a, 1 - x) / b


def t_p(t, df):
    return ibeta(df / 2, 0.5, df / (df + t * t))


def t_crit(df):
    lo, hi = 0.0, 100.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if t_p(mid, df) > 0.05:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def ci(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None, None, 0
    m = statistics.fmean(xs)
    if len(xs) < 2:
        return m, None, len(xs)
    return m, t_crit(len(xs) - 1) * statistics.stdev(xs) / math.sqrt(len(xs)), len(xs)


def fmt(m, h, d=1):
    if m is None:
        return "-"
    return f"{m:.{d}f}" + (f" ± {h:.{d}f}" if h is not None else "")


def ols(xs, ys):
    n = len(xs)
    if n < 3:
        return None
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    b = sxy / sxx
    res = [y - (my + b * (x - mx)) for x, y in zip(xs, ys)]
    s2 = sum(r * r for r in res) / (n - 2)
    se = math.sqrt(s2 / sxx) if s2 > 0 else 0.0
    t = b / se if se > 0 else float("inf")
    return {"slope": b, "se": se, "t": t, "p": t_p(abs(t), n - 2) if se > 0 else 0.0, "n": n}


def pearson(xs, ys):
    if len(xs) < 3:
        return None
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    sy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if sx == 0 or sy == 0:
        return None
    r = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / (sx * sy)
    n = len(xs)
    t = r * math.sqrt((n - 2) / max(1e-12, 1 - r * r))
    return r, t_p(abs(t), n - 2)


def compsize(path):
    """{option: {'perc': %, 'disk': B, 'uncompressed': B}} from the TOTAL lines of compsize -b."""
    out, cur = {}, None
    try:
        for line in open(path):
            if line.startswith("== "):
                cur = line[3:].strip()
            m = re.match(r"TOTAL\s+(\d+)%\s+(\d+)\s+(\d+)\s+(\d+)", line)
            if m and cur:
                out[cur] = {"perc": int(m.group(1)), "disk": int(m.group(2)), "uncompressed": int(m.group(3)), "referenced": int(m.group(4))}
    except OSError:
        pass
    return out


def main(out):
    rows = list(csv.DictReader(open(os.path.join(out, "summary.csv")))) if os.path.exists(os.path.join(out, "summary.csv")) else []
    parts = []

    # ================================================================ phase M
    mconds = order({os.path.basename(p) for p in glob.glob(os.path.join(out, "M", "*"))})
    if mconds:
        t = []
        for c in mconds:
            r1 = [r for r in rows if r["exp"] == "M1" and r["cond"] == c]
            r2 = [r for r in rows if r["exp"] == "M2" and r["cond"] == c]
            a = num(r1[0]["tx_per_s"]) if r1 else None
            b = num(r2[0]["tx_per_s"]) if r2 else None
            t.append([c, fmt(a, None), r1[0]["p50_ms"] if r1 else "-", fmt(b, None), r2[0]["p50_ms"] if r2 else "-",
                      r2[0]["n_identities"] if r2 else "-", f"{b / a:.2f}" if a and b else "-"])
        parts.append("Phase M throughput, 20 clients (M1 one client identity, then M2 many identities in round robin on the same network)\n"
                     + table(["cond", "M1 tx/s", "M1 p50 ms", "M2 tx/s", "M2 p50 ms", "identities", "M2/M1"], t))

        t = []
        for c in mconds:
            for lab, f in (("one identity", "blockcomp_single.json"), ("many identities", "blockcomp_multi.json")):
                d = load(os.path.join(out, "M", c, f))
                if not d:
                    t.append([c, lab] + ["-"] * 12)
                    continue
                pb = d["per_block"]
                tr = d.get("trained_dictionary", {})
                ex = d.get("extents_128k", {}).get("transaction_records", {})
                dc = d.get("decompress", {})
                cs = d.get("certificates_summary", {})
                t.append([c, lab, d["transactions"], d["raw_bytes_per_tx"],
                          f"-{pb['gzip6']['saving_pct']}%", f"-{pb['zstd3']['saving_pct']}%",
                          f"-{pb['zstd3_certs']['saving_pct']}%" if "zstd3_certs" in pb else "-",
                          f"-{tr.get('zstd3_trained_saving_pct')}%" if tr.get("zstd3_trained_saving_pct") is not None else "-",
                          f"-{ex.get('saving_pct')}%" if ex else "-",
                          f"{d.get('cert_dictionary_bytes', '-')}/{cs.get('count', '-')}",
                          f"{pb['zstd3_certs']['bytes_per_tx']:.0f}" if "zstd3_certs" in pb else "-",
                          f"{dc.get('zstd3', {}).get('us_per_block', '-')}/{dc.get('zstd3_certs', {}).get('us_per_block', '-')}",
                          "{}/{}".format(ip.get("zstd3", {}).get("decompress_us_per_block", "-"), ip.get("zstd3_certs", {}).get("decompress_us_per_block", "-"))
                          if (ip := d.get("inprocess_zstd", {})) and "error" not in ip else "-"])
        parts.append("Phase M per-block compression (saving against the raw transaction blocks of that part of the ledger)\n"
                     "dict = raw-content dictionary of every certificate of that part (bytes / certificates); extents = zstd 3 per 128 KiB of the stored\n"
                     "records rounded to 4 KiB (transparent file-system compression without a dictionary); decompress = microseconds per block\n"
                     "without / with the dictionary: CLI = one zstd process over one file per block (an upper bound); in-process = libzstd through Node\n"
                     + table(["cond", "ledger part", "tx", "raw B/tx", "gzip6", "zstd3", "zstd3+dict", "trained", "extents",
                              "dict B/certs", "zstd3+dict B/tx", "decompress us (CLI)", "decompress us (in-process)"], t))

        t = []
        keys = ["copy compress=zstd:3", "copy compress-force=zstd:3", "append compress=zstd:3", "append compress-force=zstd:3"]
        for c in mconds:
            cs = compsize(os.path.join(out, "M", c, "btrfs.txt"))
            d1 = load(os.path.join(out, "M", c, "blockcomp_single.json")) or {}
            est = d1.get("extents_128k", {}).get("whole_files", {})
            g = lambda k: (f"{100 * cs[k]['disk'] / cs[k]['referenced']:.1f}%" if k in cs and cs[k]["referenced"] else "-")
            t.append([c] + [g(k) for k in keys] + [f"{100 * est['compressed_on_disk'] / est['bytes']:.1f}%" if est else "-",
                            str(cs[keys[0]]["referenced"]) if keys[0] in cs else "-"])
        parts.append("btrfs volume (whole block files of the phase M ledger: one-identity and many-identity parts together)\n"
                     "disk usage (compsize) as a percentage of the file size; copy = files copied whole, append = rewritten one block at a\n"
                     "time with fsync after each, as the peer writes them; estimate = 128 KiB-extent estimate of blockcomp.py\n"
                     + table(["cond", "copy compress", "copy force", "append compress", "append force", "estimate", "file bytes"], t))

        # TLS groups
        for c in mconds:
            d = load(os.path.join(out, "M", c, "kemprobe.json"))
            if not d:
                continue
            groups = d["groups"]
            t = [["client self-test"] + [("yes" if x["ok"] else "no") for x in (d.get("client_selftest") or [])]]
            for tg in d["targets"]:
                t.append([tg["name"]] + [("yes" if x["ok"] else "no") for x in tg["results"]])
            parts.append(f"TLS 1.3 key-exchange groups accepted (one group offered per handshake), network {c}; node {d['node']}, OpenSSL {d['openssl']}\n"
                         + table(["target"] + groups, t))
            break
        others = []
        first = None
        for c in mconds:
            d = load(os.path.join(out, "M", c, "kemprobe.json"))
            if not d:
                continue
            sig = [(tg["name"], [x["ok"] for x in tg["results"]]) for tg in d["targets"]]
            if first is None:
                first = sig
            elif sig != first:
                others.append(c)
        if first is not None:
            parts.append("key-exchange groups identical on every network: " + ("yes" if not others else "no, differs on " + ", ".join(others)))
        for c in mconds:
            p = os.path.join(out, "M", c, "kem_versions.txt")
            if os.path.exists(p):
                parts.append(f"node versions and chaincode link ({c})\n" + open(p).read().strip())
                break

        d = load(os.path.join(out, "M", "mldsa87", "negctl.json"))
        if d:
            t = [[r["test"], r["expected"], r["stage"] or "-", r.get("code_name") or "-", r.get("substitute_signature_bytes", "-"),
                  r.get("original_signature_bytes", "-"), "yes" if r.get("pass") else "NO"] for r in d["results"]]
            parts.append(f"Negative controls on the ML-DSA-87 network: {d['passed']}/{d['tests']} as expected\n"
                         + table(["test", "expected", "stage", "code", "substitute sig B", "original sig B", "as expected"], t))

    # ================================================================ phase W
    wrows = [r for r in rows if r["exp"] == "W"]
    if wrows:
        t = []
        for c in order({r["cond"] for r in wrows}):
            byrep = {}
            for r in wrows:
                if r["cond"] == c:
                    byrep.setdefault(r["rep"], {})[r["net"].split("_")[0] if not r["net"].endswith("unverified") else r["net"]] = r
            none = [num(v["none"]["tx_per_s"]) for v in byrep.values() if "none" in v]
            wan = [num(v["wan10"]["tx_per_s"]) for v in byrep.values() if "wan10" in v]
            ratios = [num(v["wan10"]["tx_per_s"]) / num(v["none"]["tx_per_s"]) for v in byrep.values() if "none" in v and "wan10" in v]
            p50n = [num(v["none"]["p50_ms"]) for v in byrep.values() if "none" in v]
            p50w = [num(v["wan10"]["p50_ms"]) for v in byrep.values() if "wan10" in v]
            t.append([c, len(byrep), fmt(*ci(none)[:2]), fmt(*ci(wan)[:2]), fmt(*ci(ratios)[:2], d=3), fmt(*ci(p50n)[:2], d=0), fmt(*ci(p50w)[:2], d=0)])
        parts.append("Phase W: 10 ms delay and 10 Mbit/s on every node's traffic to the other nodes, 20 clients\n"
                     + table(["cond", "reps", "tx/s none", "tx/s 10 Mbit/s", "ratio (paired)", "p50 ms none", "p50 ms 10 Mbit/s"], t))
        bad = [r for r in wrows if "unverified" in r["net"]]
        if bad:
            parts.append(f"WARNING: {len(bad)} phase W rows have unverified round trips")

    # ================================================================ phase L
    for c in order({os.path.basename(p) for p in glob.glob(os.path.join(out, "L", "*"))}):
        D = os.path.join(out, "L", c)
        lr = sorted([r for r in rows if r["exp"] == "L" and r["cond"] == c], key=lambda r: int(r["chunk"]))
        try:
            growth = {int(r["step"]): r for r in csv.DictReader(open(os.path.join(D, "ledger_growth.csv")))}
        except OSError:
            growth = {}
        try:
            mem = [{k: num(v) for k, v in r.items()} for r in csv.DictReader(open(os.path.join(D, "memio.csv")))]
        except OSError:
            mem = []
        t, xs, ys, rd = [], [], [], []
        for r in lr:
            k = int(r["chunk"])
            t0, t1 = num(r["start_unix"]), num(r["end_unix"])
            w = [m for m in mem if m["unix_time"] is not None and t0 - 6 <= m["unix_time"] <= t1 + 6]   # samples every 5 s
            g = growth.get(k)
            hw = (num(g["ledger_total"]) + num(g["peer2_ledger_total"]) + num(g["orderer_ledger_total"])) / 1e9 if g else None
            if len(w) >= 2:
                a, b = w[0], w[-1]
                n = num(r["n_tx"]) or 1
                dt = b["cpu_total_jiffies"] - a["cpu_total_jiffies"]
                io = 100 * (b["cpu_iowait_jiffies"] - a["cpu_iowait_jiffies"]) / dt if dt else None
                maj = 1000 * (b["pgmajfault"] - a["pgmajfault"]) / n
                rin = (b["pgpgin_kb"] - a["pgpgin_kb"]) / n
                wout = (b["pgpgout_kb"] - a["pgpgout_kb"]) / n
                swp = (b["pswpin"] - a["pswpin"]) + (b["pswpout"] - a["pswpout"])
                cached = statistics.fmean(m["cached_kb"] for m in w) / 1048576
                avail = min(m["mem_available_kb"] for m in w) / 1048576
                t.append([k, int(num(g["alerts"])) if g else "-", r["tx_per_s"], f"{hw:.2f}" if hw is not None else "-",
                          f"{cached:.2f}", f"{avail:.2f}", f"{maj:.1f}", f"{rin:.1f}", f"{wout:.1f}", f"{io:.1f}" if io is not None else "-", int(swp)])
                xs.append(k)
                ys.append(num(r["tx_per_s"]))
                rd.append(rin)
            else:
                t.append([k, int(num(g["alerts"])) if g else "-", r["tx_per_s"], f"{hw:.2f}" if hw is not None else "-"] + ["-"] * 7)
        if not t:
            continue
        mt = mem[0]["mem_total_kb"] / 1048576 if mem and mem[0]["mem_total_kb"] else None
        s = f"Phase L {c}: 50 clients, chunks of {lr[0]['n_tx'] if lr else '?'} alerts; host memory {mt:.2f} GiB\n" if mt else f"Phase L {c}\n"
        s += ("per chunk: host-wide ledger (both peers + orderer) after the chunk, mean page cache and lowest available memory\n"
              "during the chunk, major page faults per 1000 alerts, KiB read from and written to disk per alert (pgpgin/pgpgout),\n"
              "CPU time in I/O wait, pages swapped\n")
        s += table(["chunk", "alerts", "tx/s", "ledger GB", "cache GiB", "avail GiB", "majflt/1k", "read KiB/alert", "write KiB/alert", "iowait %", "swap pages"], t)
        f = ols([float(x) for x in range(1, len(lr) + 1)], [num(r["tx_per_s"]) for r in lr]) if len(lr) >= 3 else None
        if f:
            s += f"\ntrend of tx/s over chunks: {f['slope']:+.2f} tx/s per chunk (SE {f['se']:.2f}), p = {f['p']:.3g}, n = {f['n']}"
        pr = pearson(rd, ys) if len(rd) >= 3 else None
        if pr:
            s += f"\ncorrelation of tx/s with disk reads per alert: r = {pr[0]:+.2f}, p = {pr[1]:.3g}"
        parts.append(s)

    print("\n\n".join(parts) if parts else "no results")


if __name__ == "__main__":
    main(sys.argv[1])
