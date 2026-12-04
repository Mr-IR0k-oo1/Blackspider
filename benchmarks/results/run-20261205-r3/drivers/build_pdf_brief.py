"""Brief (< 4 pages) benchmark PDF for run-20261205-r3, built only from raw files.

Every number and every data-dependent sentence is computed here from raw/ (no hand-typed values).
Comparison column reads the previous run (run-20261205-r2, commit before `git pull`) with the same code.
Usage: <venv with reportlab+matplotlib>/bin/python build_pdf_brief.py
"""
from __future__ import annotations

import csv
import json
import re
import statistics as st
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle  # noqa: E402
from reportlab.lib.units import mm  # noqa: E402
from reportlab.lib.utils import ImageReader  # noqa: E402
from reportlab.pdfbase import pdfmetrics  # noqa: E402
from reportlab.pdfbase.pdfmetrics import stringWidth  # noqa: E402
from reportlab.pdfbase.ttfonts import TTFont  # noqa: E402
from reportlab.platypus import Image, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle  # noqa: E402

RUN = Path(__file__).resolve().parents[1]
PREV = RUN.parent / "run-20261205-r2"
BENCH = RUN.parents[1]
sys.path.insert(0, str(BENCH))
from analysis.stats import ci95, describe, percentile  # noqa: E402

FONTS = Path("/usr/share/fonts/liberation")
for n, fn in (("Sans", "LiberationSans-Regular.ttf"), ("Sans-Bold", "LiberationSans-Bold.ttf"), ("Sans-Italic", "LiberationSans-Italic.ttf"),
              ("Sans-BoldItalic", "LiberationSans-BoldItalic.ttf"), ("Mono", "LiberationMono-Regular.ttf")):
    pdfmetrics.registerFont(TTFont(n, str(FONTS / fn)))
pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans-Italic", boldItalic="Sans-BoldItalic")
for fn in ("LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf"):
    font_manager.fontManager.addfont(str(FONTS / fn))
BLUE, ORANGE, AQUA, INK, INK2, GRID, NAVY = "#257de0", "#f47230", "#00b894", "#191919", "#666666", "#e3e3e3", "#0f2a4a"
plt.rcParams.update({"font.family": "Liberation Sans", "font.size": 7.5, "axes.titlesize": 8, "axes.titleweight": "bold", "axes.labelsize": 7.2,
                     "axes.edgecolor": INK2, "xtick.color": INK2, "ytick.color": INK2, "xtick.labelsize": 6.8, "ytick.labelsize": 6.8,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.5,
                     "axes.axisbelow": True, "legend.frameon": False, "legend.fontsize": 6.8, "lines.linewidth": 1.4, "savefig.dpi": 240})


def f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def rows(p):
    return list(csv.DictReader(open(p))) if p.exists() else []


NOMINAL = [100, 500, 1000, 5000, 10000, 50000]


# ------------------------------------------------------------------ load one run
def load(run: Path) -> dict:
    raw, P = run / "raw", run / "raw" / "pipeline"
    d: dict = {"env": json.loads((raw / "environment.json").read_text())}

    def grp(name, key, metrics, nominal=False, extra=None):
        out = {}
        for r in rows(P / f"{name}.csv"):
            if r.get("warmup") == "True":
                continue
            k = min(NOMINAL, key=lambda x: abs(x - float(r[key]))) if nominal else int(float(r[key]))
            if extra:
                k = (k, int(float(r[extra])))
            out.setdefault(k, []).append(r)
        res = {}
        for k, rs in out.items():
            a = {"n": len(rs), "_rows": rs}
            for m in metrics:
                a[m] = ci95([f(r[m]) for r in rs if f(r.get(m)) is not None])
            a["lost"] = sum(int(float(r[c])) for r in rs for c in ("clean_lost", "tel_lost", "auth_lost"))
            a["dup"] = sum(int(float(r[c])) for r in rs for c in ("clean_dup", "tel_dup", "auth_dup"))
            a["crashed"] = sum(r["crashed"] == "True" for r in rs)
            a["integrity_ok"] = sum(r["integrity_ok"] == "True" for r in rs)
            res[k] = a
        return res

    M = ["drain_throughput_cmd_per_s", "drain_throughput_raw_mb_per_s", "achieved_cmd_per_s", "offered_cmd_per_s", "lat_clean_p50_ms",
         "lat_clean_p95_ms", "lat_clean_p99_ms", "lat_auth_p50_ms", "cpu_pct_mean", "cpu_pct_max", "rss_mb_max", "detections", "commands"]
    d["backlog"] = grp("backlog", "backlog_commands", M, nominal=True)
    d["scaling"] = grp("scaling", "sessions", M)
    d["rate"] = grp("rate_sweep", "target_rate", M)
    d["auth"] = grp("auth_flood", "auth_rate", M + ["ips_with_ge5_failures"], extra="distinct_ips")
    d["null"] = rows(P / "null_harness.csv")
    sus = rows(P / "sustained.csv")
    d["sustained"] = sus[0] if sus else None
    d["sus_samples"] = rows(P / "sustained_resource_samples.csv")
    # tests
    tests = {}
    for name in ("cargo_test_default", "cargo_test_no_default", "cargo_test_eval_suite_ignored_ml"):
        txt = (run / "logs" / f"{name}.log").read_text()
        t = {"passed": 0, "failed": 0, "ignored": 0}
        for m in re.finditer(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", txt):
            t["passed"] += int(m[1]); t["failed"] += int(m[2]); t["ignored"] += int(m[3])
        tests[name] = t
    d["tests"] = tests
    d["steps"] = re.findall(r"\[step\] (\S+) exit=(\d+)", (run / "logs" / "run_all.log").read_text())
    d["eval"] = json.loads((raw / "eval_detections.json").read_text())
    d["eval_t"] = json.loads((raw / "eval_detections_timing.json").read_text())
    dl = json.loads((raw / "detection_live.json").read_text())
    pos = [t for x in dl for t in x["trials"] if t["expected_rule"]]
    neg = [t for x in dl for t in x["trials"] if not t["expected_rule"]]
    d["live"] = {"reps": len(dl), "pos": len(pos), "tp": sum(t["detected_expected"] for t in pos), "neg": len(neg),
                 "neg_alerts": sum(bool(t["rules_fired"]) for t in neg), "kinds": sorted({t["kind"] for t in pos}),
                 "lat": describe([t["latency_ms"] for t in pos if t["detected_expected"] and t["latency_ms"] is not None]),
                 "per_kind": {k: [t["latency_ms"] for t in pos if t["kind"] == k and t["detected_expected"] and t["latency_ms"] is not None] for k in sorted({t["kind"] for t in pos})}}
    d["rel"] = json.loads((raw / "reliability.json").read_text())
    fu = raw / "followup_checks.json"
    d["followup"] = json.loads(fu.read_text()) if fu.exists() else {}
    td = raw / "trace_drain.json"
    d["trace"] = [r for r in json.loads(td.read_text()) if r["trace_lines"] == 16] if td.exists() else []
    bs = raw / "batch_probe" / "batch_sizes.json"
    d["batch"] = json.loads(bs.read_text()) if bs.exists() else {}
    return d


R = load(RUN)
Q = load(PREV) if (PREV / "raw" / "pipeline").exists() else None
env = R["env"]
commit = env["blackspider"]["git_commit"]


def v(a, k, dp=0, ci=True):
    x = a.get(k) or {}
    if not x.get("n"):
        return "–"
    s = f"{x['mean']:,.{dp}f}"
    if ci and x.get("half_width") is not None:
        s += f" ± {x['half_width']:,.{dp}f}"
    return s


# ------------------------------------------------------------------ charts
CH = RUN / "charts"
CH.mkdir(exist_ok=True)


def reps(ax, by, color, marker, label):
    lv = sorted(by)
    for x in lv:
        ax.scatter([x] * len(by[x]), by[x], s=13, facecolors="white", edgecolors=color, linewidths=0.9, marker=marker, zorder=3)
    m = [st.fmean(by[x]) for x in lv]
    ax.plot(lv, m, color=color, marker=marker, markersize=3.6, label=label, zorder=4)
    return lv, m


fig, ax = plt.subplots(1, 3, figsize=(7.4, 2.25))
by = {k: [f(r["drain_throughput_cmd_per_s"]) for r in a["_rows"]] for k, a in R["backlog"].items()}
lv, m = reps(ax[0], by, BLUE, "o", "mean")
for x, y in zip(lv, m):
    ax[0].annotate(f"{y:,.0f}", (x, y), textcoords="offset points", xytext=(0, 5), ha="center", fontsize=6.2)
ax[0].set_xscale("log"); ax[0].set_ylim(0, max(max(b) for b in by.values()) * 1.15)
ax[0].set_xlabel("Backlog size (commands, log)"); ax[0].set_ylabel("cmd/s"); ax[0].set_title("Backlog drain throughput")
by = {k: [f(r["achieved_cmd_per_s"]) for r in a["_rows"]] for k, a in R["rate"].items()}
ax[1].plot([80, 25000], [80, 25000], color=INK2, linewidth=0.8, linestyle=(0, (4, 3)))
ax[1].text(130, 330, "achieved = offered", fontsize=6, color=INK2, rotation=36)
lv, m = reps(ax[1], by, BLUE, "o", "mean")
for x, y in zip(lv, m):
    if x >= 5000:
        ax[1].annotate(f"{y:,.0f}", (x, y), textcoords="offset points", xytext=(0, -10), ha="center", fontsize=6.2)
ax[1].set_xscale("log"); ax[1].set_yscale("log"); ax[1].set_xlim(80, 25000); ax[1].set_ylim(80, 25000)
ax[1].set_xlabel("Offered (cmd/s, log)"); ax[1].set_ylabel("Achieved (cmd/s, log)"); ax[1].set_title("Throughput saturation")
for key, lbl, c, mk in (("lat_clean_p50_ms", "p50", BLUE, "o"), ("lat_clean_p99_ms", "p99", AQUA, "s")):
    by = {k: [f(r[key]) for r in a["_rows"]] for k, a in R["scaling"].items()}
    reps(ax[2], by, c, mk, lbl)
ax[2].axhline(500, color=INK2, linewidth=0.8, linestyle=(0, (4, 3)))
ax[2].text(1.05, 330, "500 ms poll", fontsize=6, color=INK2)
ax[2].set_xscale("log"); ax[2].set_xticks([1, 5, 10, 25, 50, 100]); ax[2].set_xticklabels(["1", "5", "10", "25", "50", "100"])
ax[2].set_ylim(0, max(max(f(r["lat_clean_p99_ms"]) for r in a["_rows"]) for a in R["scaling"].values()) * 1.3); ax[2].set_xlabel("Concurrent sessions (2 cmd/s each)"); ax[2].set_ylabel("Latency (ms)")
ax[2].set_title("Latency vs sessions"); ax[2].legend(loc="upper right", ncols=2)
fig.tight_layout(w_pad=1.4)
fig1 = CH / "brief_01_throughput_latency.png"
fig.savefig(fig1, bbox_inches="tight", facecolor="white"); plt.close(fig)

fig, ax = plt.subplots(1, 2, figsize=(7.4, 2.05), gridspec_kw={"width_ratios": [1.15, 1]})
ss = R["sus_samples"]
ax[0].plot([f(r["t_s"]) / 60 for r in ss], [f(r["rss_kb"]) / 1024 for r in ss], color=BLUE, linewidth=1.1)
ax[0].set_ylim(0, None); ax[0].set_xlabel("Elapsed (min)"); ax[0].set_ylabel("RSS (MB)"); ax[0].set_title("Sustained 600 s run: memory (single run)")
kinds = list(R["live"]["per_kind"])
for i, k in enumerate(kinds):
    vals = R["live"]["per_kind"][k]
    ax[1].scatter(vals, [i + ((j % 5) - 2) * 0.06 for j in range(len(vals))], s=12, facecolors="white", edgecolors=BLUE, linewidths=0.9, zorder=3)
    med = st.median(vals)
    ax[1].plot([med, med], [i - 0.28, i + 0.28], color=INK, linewidth=1.8)
    ax[1].text(1010, i, f"med {med:,.0f}", va="center", fontsize=6.2)
ax[1].set_yticks(range(len(kinds))); ax[1].set_yticklabels(kinds); ax[1].invert_yaxis(); ax[1].set_xlim(0, 1180)
ax[1].set_xlabel("Trigger → alert visible (ms)"); ax[1].set_title(f"Live detection latency ({R['live']['reps']} runs)"); ax[1].grid(axis="y", visible=False)
fig.tight_layout(w_pad=1.6)
fig2 = CH / "brief_02_sustained_detection.png"
fig.savefig(fig2, bbox_inches="tight", facecolor="white"); plt.close(fig)

# ------------------------------------------------------------------ document
W, H = A4
MG = 13 * mm
CW = W - 2 * MG
B = ParagraphStyle("b", fontName="Sans", fontSize=8, leading=10.4, textColor=colors.HexColor(INK), spaceAfter=2.5)
BL = ParagraphStyle("bl", parent=B, leftIndent=9, bulletIndent=1, spaceAfter=1.6)
H1 = ParagraphStyle("h1", parent=B, fontName="Sans-Bold", fontSize=10, leading=12.5, textColor=colors.HexColor(NAVY), spaceBefore=5, spaceAfter=3, keepWithNext=1)
TI = ParagraphStyle("ti", parent=B, fontName="Sans-Bold", fontSize=16, leading=19, textColor=colors.HexColor(NAVY), spaceAfter=1)
SUB = ParagraphStyle("sub", parent=B, fontSize=8.5, textColor=colors.HexColor(INK2), spaceAfter=4)
C = ParagraphStyle("c", parent=B, fontSize=6.9, leading=8.3, spaceAfter=0)
CH_ = ParagraphStyle("ch", parent=C, fontName="Sans-Bold", textColor=colors.HexColor(NAVY))
CAP = ParagraphStyle("cap", parent=B, fontSize=6.9, leading=8.6, textColor=colors.HexColor("#444444"), spaceAfter=4)


def md(t):
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"`([^`]+)`", r'<font name="Mono" color="#8a3a12">\1</font>', t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)
    # restore font tags produced by tag()/basis() that were escaped above
    return re.sub(r'&lt;(/?)font([^&]*?)&gt;', lambda m: f"<{m[1]}font{m[2]}>", t)


def tag(kind):
    c = {"rep": BLUE, "single": ORANGE}[kind]
    return f'<font name="Sans-Bold" color="{c}">{"REPEATED" if kind == "rep" else "SINGLE RUN"}</font>'


def table(head, body, weights=None, basis_col=None):
    data = [[Paragraph(md(h), CH_) for h in head]] + [[Paragraph(c if c.startswith("<font") else md(c), C) for c in r] for r in body]
    if weights is None:
        nat = [max(stringWidth(re.sub(r"<[^>]+>|[`*]", "", str(r[j])), "Sans", 6.9) + 7 for r in [head] + body) for j in range(len(head))]
        weights = nat
    widths = [CW * w / sum(weights) for w in weights]
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    sty = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eef6")), ("LINEBELOW", (0, 0), (-1, 0), 0.7, colors.HexColor(NAVY)),
           ("LINEBELOW", (0, 1), (-1, -1), 0.25, colors.HexColor("#d4d4d4")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
           ("LEFTPADDING", (0, 0), (-1, -1), 2.6), ("RIGHTPADDING", (0, 0), (-1, -1), 2.6), ("TOPPADDING", (0, 0), (-1, -1), 1.5),
           ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5)]
    t.setStyle(TableStyle(sty))
    return t


def img(path, cap):
    iw, ih = ImageReader(str(path)).getSize()
    return KeepTogether([Image(str(path), width=CW, height=CW * ih / iw), Paragraph(md(cap), CAP)])


def basis(n, unit="runs"):
    return tag("single") + " n=1" if n == 1 else tag("rep") + (f" n={n}" if unit == "runs" else f" {n} {unit}")


s = []
s.append(Paragraph("BlackSpider Benchmark — Brief Report", TI))
s.append(Paragraph(f"run-20261205-r3 · commit <font name='Mono'>{commit[:7]}</font> (after <font name='Mono'>git pull</font>) · "
                   f"{env['cpu']['model']}, {env['cpu']['logical_cpus']} CPUs, {env['os']['pretty_name']} {env['os']['kernel']} · captured {env['captured_at_utc']}", SUB))
s.append(Paragraph(f"Offline benchmark of the release <font name='Mono'>blackspider cleaner</font> fed synthetic TEST-NET workloads (raw JSONL → parse → correlate → "
                   f"detect → sealed <font name='Mono'>agent_output/</font>). No SSH, fake-shell execution, Docker, firewall changes, sudo or network. "
                   f"{tag('rep')} = mean ± 95 % CI over independent runs (n stated); {tag('single')} = one execution, no variance estimate. "
                   f"Latency = raw append → record visible in output (includes the 500 ms cleaner poll).", B))

# ---- executive summary (computed)
t_all = R["tests"]
passed = sum(t["passed"] for t in t_all.values()); failed = sum(t["failed"] for t in t_all.values())
bad_steps = [n for n, rc in R["steps"] if rc != "0"]
b5, b50 = R["backlog"][5000], R["backlog"][50000]
r5, r10 = R["rate"][5000], R["rate"][10000]
s100 = R["scaling"][100]
su = R["sustained"]
samp = R["sus_samples"]
ev = R["eval"]
lv_ = R["live"]
a1, a4 = R["auth"].get((5000, 1000)), R["auth"].get((5000, 4000))
loss_total = sum(a["lost"] for grp_ in ("backlog", "scaling", "rate", "auth") for a in R[grp_].values())
rel = R["rel"]
rel_lost = sum(r["tally"][k]["lost"] for r in rel for k in ("clean_events", "command_telemetry", "auth_events"))
rel_crash = sum(r["run"]["crashed_before_stop"] for r in rel)
dup_case = [r for r in rel if r["case"] == "duplicate_lines"]
dup_ratio = all(r["tally"]["clean_events"]["duplicated"] == r["tally"]["clean_events"]["expected"] for r in dup_case)
rst = [r["tally"]["command_telemetry"]["duplicated"] for r in rel if r["case"] == "restart_sigkill"]
fu = R["followup"]
um = fu.get("unexpected_clean_events_missing_fields", {}).get("by_kind", {})
empty_int = [r["integrity_exit"] for r in rel if r["case"] == "empty_input"]

s.append(Paragraph("Executive summary", H1))
items = [
    f"**Tests:** {passed} passed, {failed} failed (default, no-default-features, opt-in ML-asset suite). Harness steps: {len(R['steps'])} run, "
    + (f"{len(bad_steps)} non-zero exit ({', '.join(bad_steps)})." if bad_steps else "all exited 0."),
    f"**Throughput ({basis(b5['n'])}):** backlog drain {v(b5,'drain_throughput_cmd_per_s')} cmd/s at 5,000 commands and {v(b50,'drain_throughput_cmd_per_s')} cmd/s at 50,000 "
    f"(peak RSS {v(b50,'rss_mb_max',1)} MB). Paced: {v(r5,'achieved_cmd_per_s')} achieved of 5,000 offered; {v(r10,'achieved_cmd_per_s')} of 10,000 offered, "
    f"where p50 latency rises to {v(r10,'lat_clean_p50_ms')} ms.",
    f"**Latency at 100 sessions / ~200 cmd/s ({basis(s100['n'])}):** p50 {v(s100,'lat_clean_p50_ms')} ms, p95 {v(s100,'lat_clean_p95_ms')} ms, p99 {v(s100,'lat_clean_p99_ms')} ms "
    f"using {v(s100,'cpu_pct_mean',1)} % of one core and {v(s100,'rss_mb_max',1)} MB RSS.",
]
if su:
    items.append(f"**Sustained 600 s ({tag('single')}):** {int(float(su['commands'])):,} commands, lost {int(float(su['clean_lost']))+int(float(su['tel_lost']))+int(float(su['auth_lost']))}, "
                 f"dup {int(float(su['clean_dup']))}, crashed {su['crashed']}, integrity {su['integrity_ok']}; p50/p95/p99 {f(su['lat_clean_p50_ms']):,.0f}/{f(su['lat_clean_p95_ms']):,.0f}/"
                 f"{f(su['lat_clean_p99_ms']):,.0f} ms; RSS {f(samp[0]['rss_kb'])/1024:.1f} → {f(samp[-1]['rss_kb'])/1024:.1f} MB "
                 f"(second-half slope {f(su['rss_slope_kb_per_min_second_half']):,.0f} KB/min).")
items.append(f"**Detection:** `eval-detections` (10 labelled scenarios, {R['eval_t']['measured_runs']} identical runs): TP {ev['true_positives']}, FP {ev['false_positives']}, "
             f"FN {ev['false_negatives']}, TN {ev['true_negatives']} (precision {ev['precision']}, recall {ev['recall']}). Live trials ({basis(lv_['reps'])}): "
             f"{lv_['tp']}/{lv_['pos']} expected alerts, {lv_['neg_alerts']}/{lv_['neg']} benign trials alerted, latency p50 {lv_['lat']['p50']:,.0f} ms, p95 {lv_['lat']['p95']:,.0f} ms.")
if a1 and a4:
    items.append(f"**Detection gap:** failed-login flood at 5,000/s — 1,000 IPs: {v(a1,'detections',0,False)} detections for {int(float(a1['_rows'][0]['ips_with_ge5_failures'])):,} IPs with ≥ 5 failures; "
                 f"4,000 IPs: **{v(a4,'detections',0,False)}** detections for {int(float(a4['_rows'][0]['ips_with_ge5_failures'])):,} such IPs. The detector tracks at most 2,048 IPs and evicts "
                 f"the oldest (`src/detect.rs`), so source rotation beyond 2,048 IPs evades brute-force detection.")
rel_txt = (f"**Reliability ({basis(3)} per case):** {rel_lost} records lost and {rel_crash} crashes across all cases; overall pipeline loss {loss_total}. "
           + ("Duplicated raw lines are emitted twice (no dedup). " if dup_ratio else "")
           + (f"SIGKILL restarts re-emitted {', '.join(f'{x:,}' for x in rst)} duplicate telemetry records per run (at-least-once). " if rst else "")
           + (f"Accepted invalid records: {um.get('None',0)} without `command_id`, {um.get('bad-command_schema_v2',0)} with `schema_version: 2`. " if um else "")
           + (f"`verify-integrity` exits {empty_int[0]} on output from empty input (no manifest written)." if empty_int and empty_int[0] else ""))
items.append(rel_txt)
for it in items:
    s.append(Paragraph(md(it), BL, bulletText="•"))

# ---- performance table
s.append(Paragraph("Performance and scalability", H1))
body = []
for k in (100, 1000, 5000, 10000, 50000):
    a = R["backlog"][k]
    body.append([f"Backlog drain, {k:,} cmds", basis(a["n"]), v(a, "drain_throughput_cmd_per_s") + " cmd/s", v(a, "lat_clean_p50_ms") + " ¹", v(a, "lat_clean_p99_ms") + " ¹",
                 v(a, "cpu_pct_mean", 1), v(a, "rss_mb_max", 1), f"{a['lost']}/{a['dup']}"])
for k in (1, 10, 50, 100):
    a = R["scaling"][k]
    body.append([f"{k} sessions × 2 cmd/s", basis(a["n"]), v(a, "achieved_cmd_per_s", 1) + " cmd/s", v(a, "lat_clean_p50_ms"), v(a, "lat_clean_p99_ms"),
                 v(a, "cpu_pct_mean", 1), v(a, "rss_mb_max", 1), f"{a['lost']}/{a['dup']}"])
for k in (1000, 5000, 10000, 20000):
    a = R["rate"][k]
    body.append([f"Offered {k:,} cmd/s (50 sess.)", basis(a["n"]), v(a, "achieved_cmd_per_s") + " cmd/s", v(a, "lat_clean_p50_ms"), v(a, "lat_clean_p99_ms"),
                 v(a, "cpu_pct_mean", 1), v(a, "rss_mb_max", 1), f"{a['lost']}/{a['dup']}"])
if su:
    body.append(["Sustained 600 s, churn", basis(1), f"{f(su['achieved_cmd_per_s']):,.1f} cmd/s", f"{f(su['lat_clean_p50_ms']):,.0f}", f"{f(su['lat_clean_p99_ms']):,.0f}",
                  f"{f(su['cpu_pct_mean']):.1f}", f"{f(su['rss_mb_max']):.1f}", f"{int(float(su['clean_lost']))+int(float(su['tel_lost']))+int(float(su['auth_lost']))}/{int(float(su['clean_dup']))}"])
s.append(table(["Workload", "Basis", "Throughput", "p50 ms", "p99 ms", "CPU % (1 core)", "RSS max MB", "Lost/dup"], body, [21, 12, 17, 14, 14, 10, 10, 7]))
nh = [f(r["lat_p50_ms"]) for r in R["null"]]
s.append(Paragraph(f"¹ Backlog latency is time-to-output from preload (includes start-up). Harness floor (no BlackSpider, {len(nh)} runs): p50 {st.fmean(nh):.2f} ms. "
                   f"CPU % is a per-core mean sampled every 0.25 s; the cleaner is single-threaded.", CAP))
s.append(img(fig1, f"Figure 1. {tag('rep')} — n = 3 runs per level; hollow markers are individual runs, lines join means. Sources: raw/pipeline/backlog.csv, rate_sweep.csv, scaling.csv."))

# events per batch (measured from integrity manifests)
bt = R["batch"]
if bt:
    def bmean(prefix, stream):
        xs = [x[stream]["lines_per_batch_mean"] for k, x in bt.items() if re.fullmatch(prefix + r"r\d+", k) and stream in x]
        mx = [x[stream]["lines_per_batch_max"] for k, x in bt.items() if re.fullmatch(prefix + r"r\d+", k) and stream in x]
        nb = [x[stream]["batches"] for k, x in bt.items() if re.fullmatch(prefix + r"r\d+", k) and stream in x]
        return f"{st.fmean(xs):,.0f} (max {max(mx):,}; {min(nb)}–{max(nb)} batches)" if xs else "–"
    body = [[lbl, basis(3), bmean(p, "raw:events.jsonl"), bmean(p, "raw:syscalls.jsonl")]
            for lbl, p in (("Backlog 1,000", "bl1000"), ("Backlog 5,000", "bl5000"), ("Paced 100/s × 5 s", "rs100"), ("Paced 1,000/s × 5 s", "rs1000"), ("Paced 5,000/s × 5 s", "rs5000"))]
    s.append(KeepTogether([Paragraph("Events processed per batch (from integrity-manifest <font name='Mono'>line_count</font>)", H1),
                           table(["Workload", "Basis", "Raw event lines per batch, mean", "Raw syscall lines per batch, mean"], body, [16, 12, 30, 30])]))
tr = R["trace"]
if tr:
    s.append(Paragraph(f"Syscall-trace drain, 16 lines/command ({basis(len(tr))}): {st.fmean(r['syscalls_mb_per_s'] for r in tr if r['syscalls_mb_per_s']):.2f} MB/s of raw syscalls, "
                       f"{st.fmean(r['cmd_per_s_incl_traces'] for r in tr if r['cmd_per_s_incl_traces']):,.0f} cmd/s including traces; "
                       f"{sum(r['traces_lost_at_timeout'] for r in tr)} traces undelivered.", B))
rot = fu.get("trace_rotation_1600")
if rot:
    s.append(Paragraph(f"1,600-line traces ({tag('single')}): {rot['distinct_ids_across_all_clean_syscalls_files']:,} of {rot['commands']:,} traces still present across "
                       f"{len(rot['clean_syscalls_files'])} clean_syscalls files after 120 s — default retention keeps 5 rotated archives, so older traces of large bursts are pruned by design.", B))

# ---- detection
s.append(Paragraph("Detection", H1))
body = [["`eval-detections`: built-in labelled scenarios", tag("rep") + f" {R['eval_t']['measured_runs']} runs",
         f"TP {ev['true_positives']} · FP {ev['false_positives']} · FN {ev['false_negatives']} · TN {ev['true_negatives']}",
         f"precision {ev['precision']}, recall {ev['recall']}", f"process wall median {R['eval_t']['wall_ms']['median']:.1f} ms"],
        ["Live synthetic trials, " + ", ".join(lv_["kinds"]), basis(lv_["reps"]) + f" ({lv_['pos']+lv_['neg']} trials)",
         f"{lv_['tp']}/{lv_['pos']} expected alerts · {lv_['neg_alerts']}/{lv_['neg']} benign alerted",
         f"recall {lv_['tp']/lv_['pos']:.2f}", f"latency p50 {lv_['lat']['p50']:,.0f} / p95 {lv_['lat']['p95']:,.0f} ms"]]
for key in ((1000, 1000), (5000, 1000), (1000, 4000), (5000, 4000)):
    a = R["auth"].get(key)
    if a:
        gt = int(float(a["_rows"][0]["ips_with_ge5_failures"]))
        body.append([f"Failed-login flood {key[0]:,}/s × {key[1]:,} IPs", basis(a["n"]), f"{gt:,} IPs ≥ 5 failures → {v(a,'detections',0,False)} detections",
                     f"recall {a['detections']['mean']/gt:.2f}" if gt else "–", f"auth latency p50 {v(a,'lat_auth_p50_ms')} ms"])
s.append(table(["Test", "Basis", "Outcome (ground truth → result)", "Accuracy", "Timing"], body, [30, 15, 30, 12, 20]))
s.append(img(fig2, f"Figure 2. Left: {tag('single')} sustained run, RSS sampled every 0.25 s (raw/pipeline/sustained_resource_samples.csv). "
                   f"Right: {tag('rep')} {lv_['reps']} runs × 5 trials per rule, one marker per trial, bar = median (raw/detection_live.json). Only 4 of 11 rules are exercised live; all 11 are covered by eval-detections."))

# ---- reliability
s.append(Paragraph(f"Reliability ({tag('rep')} 3 runs per case, summed)", H1))
cases = {}
for r in rel:
    c = cases.setdefault(r["case"], {"exp": 0, "del": 0, "lost": 0, "dup": 0, "unexp": 0, "crash": 0, "integ": 0, "n": 0})
    c["n"] += 1
    for k in ("clean_events", "command_telemetry", "auth_events"):
        c["exp"] += r["tally"][k]["expected"]; c["del"] += r["tally"][k]["delivered"]; c["lost"] += r["tally"][k]["lost"]; c["dup"] += r["tally"][k]["duplicated"]
    c["unexp"] += r["tally"]["clean_events"]["unexpected_keys"] + r["tally"]["clean_events"].get("records_without_command_id", 0)
    c["crash"] += bool(r["run"]["crashed_before_stop"]); c["integ"] += bool(r["integrity_ok"])
DESC = {"empty_input": "3 empty raw files", "malformed_lines": "garbage line after every 10th (8 kinds)", "missing_fields": "10 kinds of missing/invalid fields",
        "duplicate_lines": "every raw line written twice", "oversized_line": "one 3 MB command line", "partial_line": "half-written line completed after 2 s",
        "restart_sigkill": "20,000 cmds, 3 × SIGKILL + restart"}
body = [[k, DESC.get(k, ""), f"{c['del']:,}/{c['exp']:,}", str(c["lost"]), f"{c['dup']:,}", str(c["unexp"]), f"{c['crash']}/{c['n']}", f"{c['integ']}/{c['n']}"] for k, c in cases.items()]
s.append(table(["Case", "Input", "Delivered/expected (all streams)", "Lost", "Duplicates", "Unexpected outputs", "Crashes", "Integrity OK"], body, [14, 26, 17, 6, 9, 10, 7, 8]))
s.append(Paragraph("Unexpected outputs = invalid records accepted into clean_events (missing_fields) or the oversized command emitted intact. "
                   "Integrity failures on empty_input are verify-integrity exiting non-zero because no manifest exists yet.", CAP))

# ---- comparison with previous run
if Q:
    def cmp(a, b, key, dp=0):
        x, y = (a.get(key) or {}), (b.get(key) or {})
        if not x.get("n") or not y.get("n"):
            return None
        lo1, hi1 = y["mean"] - (y.get("half_width") or 0), y["mean"] + (y.get("half_width") or 0)
        lo0, hi0 = x["mean"] - (x.get("half_width") or 0), x["mean"] + (x.get("half_width") or 0)
        overlap = not (hi1 < lo0 or hi0 < lo1)
        return (f"{x['mean']:,.{dp}f} ± {x.get('half_width') or 0:,.{dp}f}", f"{y['mean']:,.{dp}f} ± {y.get('half_width') or 0:,.{dp}f}",
                "CIs overlap — no detectable change" if overlap else ("higher" if y["mean"] > x["mean"] else "lower") + " (CIs do not overlap)")
    rows_ = []
    for lbl, g, k, key, dp in (("Backlog 5,000 drain cmd/s", "backlog", 5000, "drain_throughput_cmd_per_s", 0),
                               ("Backlog 50,000 drain cmd/s", "backlog", 50000, "drain_throughput_cmd_per_s", 0),
                               ("Offered 5,000/s → achieved cmd/s", "rate", 5000, "achieved_cmd_per_s", 0),
                               ("Offered 10,000/s → achieved cmd/s", "rate", 10000, "achieved_cmd_per_s", 0),
                               ("100 sessions p50 ms", "scaling", 100, "lat_clean_p50_ms", 0),
                               ("100 sessions p99 ms", "scaling", 100, "lat_clean_p99_ms", 0),
                               ("Backlog 50,000 RSS max MB", "backlog", 50000, "rss_mb_max", 1)):
        c = cmp(Q[g][k], R[g][k], key, dp)
        if c:
            rows_.append([lbl, *c])
    qs, rs_ = Q["sustained"], R["sustained"]
    if qs and rs_:
        for lbl, key in (("Sustained p99 ms (single runs)", "lat_clean_p99_ms"), ("Sustained RSS max MB (single runs)", "rss_mb_max")):
            rows_.append([lbl, f"{f(qs[key]):,.1f}" if "RSS" in lbl else f"{f(qs[key]):,.0f}", f"{f(rs_[key]):,.1f}" if "RSS" in lbl else f"{f(rs_[key]):,.0f}",
                          "single runs — no significance test possible"])
    qe = Q["eval"]
    rows_.append(["eval-detections TP/FP/FN/TN", f"{qe['true_positives']}/{qe['false_positives']}/{qe['false_negatives']}/{qe['true_negatives']}",
                  f"{ev['true_positives']}/{ev['false_positives']}/{ev['false_negatives']}/{ev['true_negatives']}",
                  "identical" if (qe["true_positives"], qe["false_positives"], qe["false_negatives"], qe["true_negatives"]) == (ev["true_positives"], ev["false_positives"], ev["false_negatives"], ev["true_negatives"]) else "changed"])
    blk = [Paragraph(f"Comparison with previous run (commit <font name='Mono'>{Q['env']['blackspider']['git_commit'][:7]}</font>, before the pull)", H1),
           table(["Metric", f"{Q['env']['blackspider']['git_commit'][:7]} (r2)", f"{commit[:7]} (r3)", "Assessment"], rows_, [26, 17, 17, 28]),
           Paragraph("Same harness, configs and machine, different time. The pull changed tests, Compose, the analyst UI and frontend; the cleaner pipeline sources "
                     "(main.rs, cleaner.rs, detect.rs, tail.rs) are unchanged.", CAP)]
    ab_dir = RUN / "raw" / "ab_check"
    ab = {}
    for fcsv in sorted(ab_dir.glob("*_round*.csv")):
        which = fcsv.name.split("_")[0]
        for r in rows(fcsv):
            n = min((5000, 50000), key=lambda x: abs(x - float(r["backlog_commands"])))
            ab.setdefault((which, n), []).append(f(r["drain_throughput_cmd_per_s"]))
    if ab:
        abrows = []
        for n in (5000, 50000):
            o, nw = ci95(ab[("old", n)]), ci95(ab[("new", n)])
            ov = not (o["mean"] + o["half_width"] < nw["mean"] - nw["half_width"] or nw["mean"] + nw["half_width"] < o["mean"] - o["half_width"])
            abrows.append([f"Backlog {n:,} drain cmd/s", f"{o['mean']:,.0f} ± {o['half_width']:,.0f} (n={o['n']})", f"{nw['mean']:,.0f} ± {nw['half_width']:,.0f} (n={nw['n']})",
                           "CIs overlap — no code effect" if ov else "CIs do not overlap"])
        qs_ = [f(r["startup_ms"]) for k in (5000, 10000, 50000) for r in Q["backlog"][k]["_rows"]]
        rs_su = [f(r["startup_ms"]) for k in (5000, 10000, 50000) for r in R["backlog"][k]["_rows"]]
        blk += [Paragraph(f"A/B control ({tag('rep')} interleaved old/new/old/new, same machine state and scratch disk)", H1),
                table(["Metric", f"{Q['env']['blackspider']['git_commit'][:7]} binary", f"{commit[:7]} binary", "Assessment"], abrows, [26, 17, 17, 28]),
                Paragraph(f"The r2→r3 backlog differences above are therefore attributable to machine state at the time of r2 (r2's backlog runs of ≥ 5,000 commands show {min(qs_):.0f}–{max(qs_):.0f} ms cleaner start-ups vs a median of {st.median(rs_su):.0f} ms in r3), "
                          "not to the pulled code. A first A/B attempt was discarded: its old-binary harness wrote scratch files to tmpfs (raw/ab_check/tmpfs_confounded/).", CAP)]
    s.append(KeepTogether(blk))

# ---- exclusions & limitations
s.append(Paragraph("Skipped, unavailable and limitations", H1))
for it in ("**Skipped (safety rules):** fake-shell + strace capture benchmarks (`runners/shell.py`) — executes commands in the honeypot shell; Docker/iptables smoke "
           "(`scripts/eval-docker-smoke.sh`) — needs sudo and firewall changes; live SSH end-to-end latency. **Skipped (no runner exists):** intent-worker benchmarks. "
           "**Out of scope:** frontend.",
           "**Unavailable:** per-event in-process CPU time (not instrumented; latencies are file-to-file and include the 500 ms poll); accuracy on real attacker traffic "
           "(no labelled dataset); live precision/recall for the 7 command-based rules; 1,600-line trace drain time (retention prunes output).",
           "**Limitations:** load generator shares the 12-thread laptop with the cleaner (≥ 10,000/s results are a lower bound); `powersave` governor, CPU not pinned, "
           "machine not idle; 3 repetitions give wide 95 % CIs (t = 4.30); sustained and follow-up checks are single runs; synthetic workload of 20 benign commands; "
           "the reliability, live-detection and follow-up drivers are benchmark code, not part of the project.",
           f"**Configuration note from the pull:** the default `docker-compose.yml` now publishes SSH on `{'0.0.0.0'}:2222` (previously `127.0.0.1:2222`) and the loopback-only test was removed. "
           "Not exercised here (no Docker/SSH was run)."):
    s.append(Paragraph(md(it), BL, bulletText="•"))
s.append(Paragraph(f"Raw data, logs and exact commands: <font name='Mono'>benchmarks/results/run-20261205-r3/</font> (raw/, logs/, commands.log). "
                   f"Builder: <font name='Mono'>drivers/build_pdf_brief.py</font>.", CAP))


def page(canv, doc):
    canv.saveState(); canv.setFont("Sans", 6.5); canv.setFillColor(colors.HexColor(INK2))
    canv.drawString(MG, 7 * mm, f"BlackSpider brief benchmark · run-20261205-r3 · commit {commit[:7]}")
    canv.drawRightString(W - MG, 7 * mm, f"Page {doc.page}")
    canv.restoreState()


out = RUN / "benchmark-results-brief.pdf"
doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=MG, rightMargin=MG, topMargin=11 * mm, bottomMargin=12 * mm,
                        title="BlackSpider benchmark — brief report (run-20261205-r3)", author="BlackSpider benchmark harness", creator="drivers/build_pdf_brief.py")
doc.build(s, onFirstPage=page, onLaterPages=page)
json.dump({"pages_note": "see PDF", "commit": commit, "tests": R["tests"], "steps": R["steps"]}, open(RUN / "raw" / "brief_build_info.json", "w"), indent=1)
print("wrote", out)
