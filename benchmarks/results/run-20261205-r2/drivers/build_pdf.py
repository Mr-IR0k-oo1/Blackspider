"""Renders benchmark-results.md (verbatim content) + charts drawn from raw/ into benchmark-results.pdf.

Every number in the PDF text comes from benchmark-results.md unchanged; charts read only
raw/ files. Run-type tags (Repeated / Single run) are added per section; they do not alter results.
Requires: reportlab, matplotlib (installed in a scratch venv, not in the project).
Usage: <venv>/bin/python results/run-20261205-r2/drivers/build_pdf.py
"""
from __future__ import annotations

import csv
import json
import re
import statistics as st
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.lib.enums import TA_LEFT  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle  # noqa: E402
from reportlab.lib.units import mm  # noqa: E402
from reportlab.pdfbase import pdfmetrics  # noqa: E402
from reportlab.pdfbase.ttfonts import TTFont  # noqa: E402
from reportlab.platypus import (BaseDocTemplate, Frame, Image, KeepTogether, PageBreak, PageTemplate,  # noqa: E402
                                Paragraph, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents  # noqa: E402

RUN = Path(__file__).resolve().parents[1]
RAW = RUN / "raw"
P = RAW / "pipeline"
CHARTS = RUN / "charts"
CHARTS.mkdir(exist_ok=True)
FONTDIR = Path("/usr/share/fonts/liberation")

# ----------------------------------------------------------------- palette (dataviz reference, slots 1-3, validated)
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, INK2, GRID = "#191919", "#666666", "#e3e3e3"

# ----------------------------------------------------------------- fonts
for name, file in (("Sans", "LiberationSans-Regular.ttf"), ("Sans-Bold", "LiberationSans-Bold.ttf"), ("Sans-Italic", "LiberationSans-Italic.ttf"),
                   ("Sans-BoldItalic", "LiberationSans-BoldItalic.ttf"), ("Mono", "LiberationMono-Regular.ttf"), ("Mono-Bold", "LiberationMono-Bold.ttf")):
    pdfmetrics.registerFont(TTFont(name, str(FONTDIR / file)))
pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans-Italic", boldItalic="Sans-BoldItalic")
pdfmetrics.registerFontFamily("Mono", normal="Mono", bold="Mono-Bold", italic="Mono", boldItalic="Mono-Bold")
for file in ("LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf"):
    font_manager.fontManager.addfont(str(FONTDIR / file))
plt.rcParams.update({
    "font.family": "Liberation Sans", "font.size": 8.5, "axes.titlesize": 9.5, "axes.titleweight": "bold", "axes.labelsize": 8.5,
    "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2, "text.color": INK,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
    "axes.axisbelow": True, "legend.frameon": False, "legend.fontsize": 8, "lines.linewidth": 1.6, "savefig.dpi": 220,
})


def f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def rows(p):
    return list(csv.DictReader(open(p)))


def save(fig, name):
    path = CHARTS / f"{name}.png"
    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def rep_points(ax, xs_by_level, color, marker, label):
    """Individual runs as small hollow dots, mean as a line; returns means."""
    lv = sorted(xs_by_level)
    for x in lv:
        ys = xs_by_level[x]
        ax.scatter([x] * len(ys), ys, s=22, facecolors="white", edgecolors=color, linewidths=1.1, marker=marker, zorder=3)
    means = [st.fmean(xs_by_level[x]) for x in lv]
    ax.plot(lv, means, color=color, marker=marker, markersize=5, label=label, zorder=4)
    return lv, means


def note(ax, text):
    ax.text(0, -0.2, text, transform=ax.transAxes, fontsize=7.2, color=INK2, va="top")


# ----------------------------------------------------------------- charts (raw data only)
charts: dict[str, list[tuple[Path, str]]] = {}
NOMINAL = [100, 500, 1000, 5000, 10000, 50000]

# 1. backlog throughput + RSS
bl = rows(P / "backlog.csv")
thr, rss = {}, {}
for r in bl:
    n = min(NOMINAL, key=lambda x: abs(x - float(r["backlog_commands"])))
    thr.setdefault(n, []).append(f(r["drain_throughput_cmd_per_s"]))
    rss.setdefault(n, []).append(f(r["rss_mb_max"]))
fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.7))
ax = axes[0]
lv, m = rep_points(ax, thr, BLUE, "o", "mean of 3 runs")
ax.set_xscale("log"); ax.set_xlabel("Backlog size (commands, log scale)"); ax.set_ylabel("Drain throughput (cmd/s)")
ax.set_title("Drain throughput vs backlog size")
for x, y in zip(lv, m):
    ax.annotate(f"{y:,.0f}", (x, y), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=7, color=INK)
ax.set_ylim(0, max(max(v) for v in thr.values()) * 1.15)
ax = axes[1]
lv, m = rep_points(ax, rss, AQUA, "s", "mean of 3 runs")
ax.set_xscale("log"); ax.set_xlabel("Backlog size (commands, log scale)"); ax.set_ylabel("Peak RSS (MB)")
ax.set_title("Peak memory vs backlog size")
for x, y in zip(lv, m):
    ax.annotate(f"{y:.1f}", (x, y), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=7, color=INK)
ax.set_ylim(0, max(max(v) for v in rss.values()) * 1.18)
fig.tight_layout()
charts["4.2"] = [(save(fig, "01_backlog_throughput_rss"),
                  "Figure 1. Backlog drain (raw/pipeline/backlog.csv). REPEATED: n = 3 runs per size. Hollow markers are individual runs; the line joins their means. "
                  "Sizes of 1,000 or fewer drain within one or two polls, so their throughput reflects timing granularity, not capacity.")]

# 2. scaling latency
sc = [r for r in rows(P / "scaling.csv") if r["warmup"] != "True"]
fig, ax = plt.subplots(figsize=(7.2, 3.0))
series = (("lat_clean_p50_ms", "p50", BLUE, "o"), ("lat_clean_p95_ms", "p95", ORANGE, "^"), ("lat_clean_p99_ms", "p99", AQUA, "s"))
for key, lbl, c, mk in series:
    d = {}
    for r in sc:
        d.setdefault(int(r["sessions"]), []).append(f(r[key]))
    lv, m = rep_points(ax, d, c, mk, lbl)
ax.axhline(500, color=INK2, linewidth=0.9, linestyle=(0, (4, 3)))
ax.text(1.05, 330, "500 ms CLEANER_POLL (one poll interval)", fontsize=7, color=INK2)
ax.set_xscale("log"); ax.set_xticks([1, 5, 10, 25, 50, 100]); ax.set_xticklabels(["1", "5", "10", "25", "50", "100"])
ax.set_xlabel("Concurrent sessions (2 cmd/s each, log scale)"); ax.set_ylabel("Capture → clean latency (ms)")
ax.set_title("End-to-end latency vs concurrent sessions"); ax.set_ylim(0, None); ax.legend(loc="upper right", ncols=3)
fig.tight_layout()
charts["4.3"] = [(save(fig, "02_scaling_latency"),
                  "Figure 2. Latency percentiles per run (raw/pipeline/scaling.csv). REPEATED: n = 3 runs per level (warm-up excluded). Hollow markers are per-run "
                  "percentiles; lines are their means. The low-load latency (1–25 sessions) is the unexplained observation described above.")]

# 3/4. rate sweep
rs = rows(P / "rate_sweep.csv")
ach, p50, p99 = {}, {}, {}
for r in rs:
    t = int(r["target_rate"])
    ach.setdefault(t, []).append(f(r["achieved_cmd_per_s"]))
    p50.setdefault(t, []).append(f(r["lat_clean_p50_ms"]) / 1000)
    p99.setdefault(t, []).append(f(r["lat_clean_p99_ms"]) / 1000)
fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9))
ax = axes[0]
lims = [80, 25000]
ax.plot(lims, lims, color=INK2, linewidth=0.9, linestyle=(0, (4, 3)))
ax.text(150, 400, "achieved = offered", fontsize=7, color=INK2, rotation=33)
lv, m = rep_points(ax, ach, BLUE, "o", "achieved (mean of 3)")
for x, y in zip(lv, m):
    if x >= 2000:
        ax.annotate(f"{y:,.0f}", (x, y), textcoords="offset points", xytext=(0, -13), ha="center", fontsize=7, color=INK)
ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlim(lims); ax.set_ylim(lims)
ax.set_xlabel("Offered rate (cmd/s, log)"); ax.set_ylabel("Achieved rate (cmd/s, log)"); ax.set_title("Throughput saturation")
ax = axes[1]
for d, lbl, c, mk in ((p50, "p50", BLUE, "o"), (p99, "p99", AQUA, "s")):
    lv, m = rep_points(ax, d, c, mk, lbl)
    ax.annotate(lbl, (lv[-1], m[-1]), textcoords="offset points", xytext=(6, 0), va="center", fontsize=8, fontweight="bold")
ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("Offered rate (cmd/s, log)"); ax.set_ylabel("Latency (s, log)")
ax.set_title("Latency vs offered rate"); ax.legend(loc="upper left")
fig.tight_layout()
charts["4.4"] = [(save(fig, "03_rate_sweep"),
                  "Figure 3. Offered-rate sweep (raw/pipeline/rate_sweep.csv), 50 sessions, 10 s per run. REPEATED: n = 3 runs per level. Hollow markers are individual runs. "
                  "Above about 5,000 cmd/s the achieved rate stops tracking the offered rate and latency rises steeply; no records were lost at any level.")]

# 5. sustained resources (two panels, shared x, not dual-axis)
ss = rows(P / "sustained_resource_samples.csv")
t = [f(r["t_s"]) / 60 for r in ss]
fig, axes = plt.subplots(2, 1, figsize=(7.2, 3.6), sharex=True)
axes[0].plot(t, [f(r["rss_kb"]) / 1024 for r in ss], color=BLUE, linewidth=1.3)
axes[0].set_ylabel("RSS (MB)"); axes[0].set_title("Sustained 600 s run: memory and CPU over time"); axes[0].set_ylim(0, None)
axes[1].plot(t, [f(r["cpu_pct"]) for r in ss], color=AQUA, linewidth=0.7)
axes[1].set_ylabel("CPU (% of one core)"); axes[1].set_xlabel("Elapsed time (min)"); axes[1].set_ylim(0, None)
fig.tight_layout()
lat = sorted(f(r["latency_ms"]) for r in rows(P / "sustained_latencies.csv"))
fig2, ax = plt.subplots(figsize=(7.2, 2.7))
n = len(lat)
ax.plot(lat, [(i + 1) / n * 100 for i in range(n)], color=BLUE, linewidth=1.6)
for q, lbl in ((50, "p50"), (95, "p95"), (99, "p99")):
    v = lat[min(n - 1, int(round((n - 1) * q / 100)))]
    ax.axvline(v, color=INK2, linewidth=0.8, linestyle=(0, (3, 3)))
    ax.text(v * 1.04, 8 + (q - 50) / 2.2, f"{lbl} ≈ {v:,.0f} ms", fontsize=7, color=INK)
ax.set_xscale("log"); ax.set_xlabel("Capture → clean latency (ms, log)"); ax.set_ylabel("Commands at or below (%)")
ax.set_title(f"Sustained run latency distribution (n = {n:,} commands)"); ax.set_ylim(0, 101)
fig2.tight_layout()
charts["4.5"] = [(save(fig, "04_sustained_resources"),
                  f"Figure 4. Resource samples every 0.25 s (raw/pipeline/sustained_resource_samples.csv, {len(ss):,} samples). SINGLE RUN (n = 1); no confidence interval possible."),
                 (save(fig2, "05_sustained_latency_cdf"),
                  "Figure 5. Cumulative latency distribution of every command in the sustained run (raw/pipeline/sustained_latencies.csv). SINGLE RUN (n = 1). "
                  "Percentile markers are approximate nearest-rank positions for orientation; the exact values are in the table above.")]

# 6. detection latency strip
dl = json.loads((RAW / "detection_live.json").read_text())
kinds = ["BS-AUTH-001", "BS-AUTH-002", "BS-AUTH-003", "BS-DISC-001"]
fig, ax = plt.subplots(figsize=(7.2, 2.6))
for i, k in enumerate(kinds):
    vals = [tr["latency_ms"] for d in dl for tr in d["trials"] if tr["kind"] == k and tr["latency_ms"] is not None and tr["detected_expected"]]
    jitter = [(j % 5 - 2) * 0.05 for j in range(len(vals))]
    ax.scatter([v for v in vals], [i + jj for jj in jitter], s=22, facecolors="white", edgecolors=BLUE, linewidths=1.1, zorder=3)
    med = st.median(vals)
    ax.plot([med, med], [i - 0.25, i + 0.25], color=INK, linewidth=2)
    ax.text(max(vals) + 15, i, f"median {med:,.0f} ms · n = {len(vals)}", va="center", fontsize=7.2, color=INK)
ax.set_yticks(range(len(kinds))); ax.set_yticklabels(kinds); ax.invert_yaxis()
ax.set_xlim(0, 1100); ax.set_xlabel("Trigger write → detection visible (ms)"); ax.set_title("Live detection latency per rule")
ax.grid(axis="y", visible=False)
fig.tight_layout()
charts["6.2"] = [(save(fig, "06_detection_latency"),
                  "Figure 6. Each marker is one live trial (raw/detection_live.json). REPEATED: 3 runs × 5 trials = 15 trials per rule; the bar marks the median. "
                  "Benign trials (30) produced no alerts and have no latency to plot.")]

# 7. auth flood: ground truth vs detections
af = rows(P / "auth_flood.csv")
conds = [(1000, 1000), (5000, 1000), (1000, 4000), (5000, 4000)]
fig, ax = plt.subplots(figsize=(7.2, 2.7))
w = 0.36
for i, (rate, ips) in enumerate(conds):
    rr = [r for r in af if int(r["auth_rate"]) == rate and int(r["distinct_ips"]) == ips]
    gt = int(float(rr[0]["ips_with_ge5_failures"]))
    det = [f(r["detections"]) for r in rr]
    ax.bar(i - w / 2 - 0.01, gt, width=w, color=ORANGE, label="IPs with ≥ 5 failures (ground truth)" if i == 0 else None)
    ax.bar(i + w / 2 + 0.01, st.fmean(det), width=w, color=BLUE, label="Detections (mean of 3 runs)" if i == 0 else None)
    ax.text(i - w / 2, gt + 60, f"{gt:,}", ha="center", fontsize=7.5)
    ax.text(i + w / 2, st.fmean(det) + 60, f"{st.fmean(det):,.0f}", ha="center", fontsize=7.5, fontweight="bold")
ax.set_xticks(range(len(conds))); ax.set_xticklabels([f"{r:,}/s × {ip:,} IPs" for r, ip in conds])
ax.set_ylabel("Count"); ax.set_ylim(0, 4600); ax.set_title("Brute-force detections vs ground truth (2,048-IP tracking cap)")
ax.legend(loc="upper left"); ax.grid(axis="x", visible=False)
fig.tight_layout()
charts["6.3"] = [(save(fig, "07_auth_flood"),
                  "Figure 7. Failed-login floods (raw/pipeline/auth_flood.csv). REPEATED: n = 3 runs per condition; detection counts were identical in all 3 runs of each condition. "
                  "The 100/s conditions are omitted because no IP reached 5 failures (ground truth 0, detections 0).")]

# ----------------------------------------------------------------- document styles
BASE = ParagraphStyle("base", fontName="Sans", fontSize=8.8, leading=12.4, textColor=colors.HexColor(INK), alignment=TA_LEFT, spaceAfter=4)
H1 = ParagraphStyle("h1", parent=BASE, keepWithNext=1, fontName="Sans-Bold", fontSize=14, leading=18, spaceBefore=10, spaceAfter=6, textColor=colors.HexColor("#0f2a4a"))
H2 = ParagraphStyle("h2", parent=BASE, keepWithNext=1, fontName="Sans-Bold", fontSize=10.5, leading=14, spaceBefore=8, spaceAfter=4, textColor=colors.HexColor("#0f2a4a"))
BUL = ParagraphStyle("bul", parent=BASE, leftIndent=11, bulletIndent=2, spaceAfter=3)
CELL = ParagraphStyle("cell", parent=BASE, fontSize=6.9, leading=8.6, spaceAfter=0)
CELLH = ParagraphStyle("cellh", parent=CELL, fontName="Sans-Bold", textColor=colors.HexColor("#0f2a4a"))
CAP = ParagraphStyle("cap", parent=BASE, fontSize=7.6, leading=10, textColor=colors.HexColor("#444444"), spaceBefore=2, spaceAfter=8)
TAG = ParagraphStyle("tag", parent=BASE, fontSize=7.6, leading=10, spaceAfter=0)
TITLE = ParagraphStyle("title", parent=BASE, fontName="Sans-Bold", fontSize=21, leading=26, textColor=colors.HexColor("#0f2a4a"), spaceAfter=4)
SUB = ParagraphStyle("sub", parent=BASE, fontSize=10.5, leading=14, textColor=colors.HexColor(INK2), spaceAfter=10)
TOC1 = ParagraphStyle("toc1", parent=BASE, fontSize=8.8, leading=11.6, leftIndent=0)
TOC2 = ParagraphStyle("toc2", parent=BASE, fontSize=8.1, leading=10.4, leftIndent=14, textColor=colors.HexColor("#333333"))

PAGE_W, PAGE_H = A4
MARGIN = 16 * mm
CONTENT_W = PAGE_W - 2 * MARGIN


def inline(text: str) -> str:
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"`([^`]+)`", lambda m: f'<font name="Mono" color="#8a3a12">{m[1]}</font>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"(?<![\w*])\*([^*\s][^*]*?)\*(?![\w*])", r"<i>\1</i>", text)
    return text


# Run-type tags per section (added labelling; does not change any value)
RUN_TAGS = {
    "1.": ("mixed", "Mixed — each bullet states its basis; the sustained run is a single run, all other pipeline figures are means of 3 runs."),
    "4.1": ("rep", "Repeated · 3 runs × 2,000 writes"),
    "4.2": ("rep", "Repeated · 3 runs per backlog size (+1 discarded 2,000-command warm-up)"),
    "4.3": ("rep", "Repeated · 3 runs per level (+1 discarded warm-up)"),
    "4.4": ("rep", "Repeated · 3 runs per offered rate"),
    "4.5": ("single", "Single run · n = 1 (no confidence interval)"),
    "4.6": ("mixed", "Pooled · scaling and rate-sweep pools combine all repeated runs; the sustained pool is a single run"),
    "4.7": ("rep", "Repeated · 3 runs per workload (separate batch-probe pass)"),
    "4.8": ("mixed", "Mixed · 16-line rows: 3 runs · 160- and 1,600-line follow-ups: single run"),
    "5.": ("mixed", "Repeated · 3 runs per row, except the sustained 600 s row (single run)"),
    "6.1": ("rep", "Repeated · 10 measured runs (+1 warm-up); identical output in every run"),
    "6.2": ("rep", "Repeated · 3 runs × 5 trials per kind = 15 trials per kind"),
    "6.3": ("rep", "Repeated · 3 runs per condition"),
    "7.": ("mixed", "Repeated · 3 runs per case (+1 discarded warm-up) · follow-up record identification: single run"),
    "8.": ("mixed", "Repeated · 3 runs per level (values carried from §4.2–4.4)"),
}
TAG_COLORS = {"rep": BLUE, "single": ORANGE, "mixed": "#888888"}
TAG_LABEL = {"rep": "REPEATED", "single": "SINGLE RUN", "mixed": "MIXED"}


def run_tag(kind, text):
    c = TAG_COLORS[kind]
    t = Table([[Paragraph(f'<font name="Sans-Bold" color="{c}">{TAG_LABEL[kind]}</font>', TAG), Paragraph(inline(text), TAG)]],
              colWidths=[22 * mm, CONTENT_W - 22 * mm])
    t.setStyle(TableStyle([("LINEBEFORE", (0, 0), (0, 0), 2.5, colors.HexColor(c)), ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f6f7f9")),
                           ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 3),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    t.keepWithNext = True
    return t


def md_table(lines):
    cells = [[c.strip() for c in ln.strip().strip("|").split("|")] for ln in lines]
    header, body = cells[0], [r for r in cells[2:]]
    ncol = len(header)
    # column widths from content length (bounded), then scaled to the frame
    from reportlab.pdfbase.pdfmetrics import stringWidth

    def sw(txt, bold=False):
        mono = "`" in txt
        txt = re.sub(r"[`*]", "", txt)
        return stringWidth(txt, "Mono" if mono else ("Sans-Bold" if bold else "Sans"), CELL.fontSize) + 7

    mins, nats = [], []
    for j in range(ncol):
        col = [(header[j], True)] + [(r[j], False) for r in body if j < len(r)]
        mins.append(min(max(max(sw(w, b) for w in re.split(r"\s+", c) if w) if c.strip() else 10 for c, b in col), 120))
        nats.append(max(min(sw(c, b), 230) for c, b in col))
    nats = [max(n, m) for n, m in zip(nats, mins)]
    if sum(nats) <= CONTENT_W:
        widths = [n * CONTENT_W / sum(nats) for n in nats]
    else:
        spare = CONTENT_W - sum(mins)
        extra = [n - m for n, m in zip(nats, mins)]
        widths = [m + (spare * e / sum(extra) if sum(extra) and spare > 0 else 0) for m, e in zip(mins, extra)]
        if spare < 0:
            widths = [w * CONTENT_W / sum(widths) for w in widths]
    data = [[Paragraph(inline(c), CELLH) for c in header]] + [[Paragraph(inline(c), CELL) for c in r] for r in body]
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eef6")), ("LINEBELOW", (0, 0), (-1, 0), 0.8, colors.HexColor("#0f2a4a")),
             ("LINEBELOW", (0, 1), (-1, -1), 0.25, colors.HexColor("#d4d4d4")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3), ("TOPPADDING", (0, 0), (-1, -1), 2.2),
             ("BOTTOMPADDING", (0, 0), (-1, -1), 2.2)]
    for i in range(2, len(data), 2):
        style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f7f8fa")))
    t.setStyle(TableStyle(style))
    return t


def chart(path, caption):
    from reportlab.lib.utils import ImageReader
    iw, ih = ImageReader(str(path)).getSize()
    w = CONTENT_W
    h = w * ih / iw
    return KeepTogether([Spacer(1, 4), Image(str(path), width=w, height=h), Paragraph(inline(caption), CAP)])


class Doc(BaseDocTemplate):
    def afterFlowable(self, fl):
        if isinstance(fl, Paragraph) and getattr(fl, "_toc_level", None) is not None:
            key = f"h{self.seq.nextf('heading')}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(fl.getPlainText(), key, level=fl._toc_level, closed=False)
            self.notify("TOCEntry", (fl._toc_level, fl.getPlainText(), self.page, key))


def on_page(canv, doc):
    canv.saveState()
    canv.setFont("Sans", 7)
    canv.setFillColor(colors.HexColor(INK2))
    if doc.page > 1:
        canv.drawString(MARGIN, PAGE_H - 10 * mm, "BlackSpider benchmark results — run-20261205-r2")
        canv.drawRightString(PAGE_W - MARGIN, PAGE_H - 10 * mm, "commit 81085af")
        canv.setStrokeColor(colors.HexColor(GRID)); canv.setLineWidth(0.5)
        canv.line(MARGIN, PAGE_H - 11.5 * mm, PAGE_W - MARGIN, PAGE_H - 11.5 * mm)
    canv.drawString(MARGIN, 9 * mm, "Generated from benchmark-results.md and raw/ in benchmarks/results/run-20261205-r2/")
    canv.drawRightString(PAGE_W - MARGIN, 9 * mm, f"Page {doc.page}")
    canv.restoreState()


# ----------------------------------------------------------------- build story from the markdown
md = (RUN / "benchmark-results.md").read_text().splitlines()
env = json.loads((RAW / "environment.json").read_text())
story = []
story.append(Paragraph("BlackSpider Benchmark Results", TITLE))
story.append(Paragraph("Offline performance, detection and reliability benchmark of the <font name='Mono'>blackspider cleaner</font> pipeline", SUB))
meta = [["Run", "run-20261205-r2"], ["Commit", env["blackspider"]["git_commit"]], ["Captured (UTC)", env["captured_at_utc"]],
        ["Host", f"{env['cpu']['model']} · {env['cpu']['logical_cpus']} logical CPUs · {env['os']['pretty_name']} {env['os']['kernel']}"],
        ["Source", "benchmark-results.md (text and tables reproduced verbatim) · charts drawn from raw/ files"]]
mt = Table([[Paragraph(f"<b>{a}</b>", CELL), Paragraph(inline(b), CELL)] for a, b in meta], colWidths=[30 * mm, CONTENT_W - 30 * mm], hAlign="LEFT")
mt.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#d4d4d4")), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
story += [mt, Spacer(1, 10)]
story.append(Paragraph("How to read this report", H2))
story.append(Paragraph("Every value carries a provenance label: <b>(M)</b> measured, <b>(C)</b> calculated from measured values, <b>n/a</b> unavailable. "
                       "Each section also carries a run-type tag:", BASE))
for k, txt in (("rep", "Repeated · values are means across independent runs; ± is the 95 % confidence half-width (Student t)."),
               ("single", "Single run · one execution; no variance estimate exists."),
               ("mixed", "Mixed · the tag lists which parts are repeated and which are single runs.")):
    story += [run_tag(k, txt), Spacer(1, 3)]
story.append(Paragraph("In charts, hollow markers are individual runs and solid lines or markers are means. Each chart caption also states whether it is repeated or a single run.", BASE))
toc = TableOfContents()
toc.levelStyles = [TOC1, TOC2]
story += [Spacer(1, 6), Paragraph("Contents", H2), toc, PageBreak()]

i = 0
cur_sec = None
pending_charts: list = []
para_buf: list[str] = []


def flush_para():
    global para_buf
    if para_buf:
        story.append(Paragraph(inline(" ".join(para_buf)), BASE))
        para_buf = []


def flush_charts():
    global pending_charts
    for p_, c_ in pending_charts:
        story.append(chart(p_, c_))
    pending_charts = []


while i < len(md):
    ln = md[i]
    if ln.startswith("# "):
        i += 1  # title replaced by cover block
        continue
    if ln.startswith("## ") or ln.startswith("### "):
        flush_para(); flush_charts()
        level = 0 if ln.startswith("## ") else 1
        text = ln.lstrip("#").strip()
        p = Paragraph(inline(text), H1 if level == 0 else H2)
        p._toc_level = level
        story.append(p)
        num = text.split(" ")[0]
        if num in RUN_TAGS:
            story += [run_tag(*RUN_TAGS[num]), Spacer(1, 4)]
        pending_charts = list(charts.get(num.rstrip("."), []))
        i += 1
        continue
    if ln.startswith("|"):
        flush_para()
        block = []
        while i < len(md) and md[i].startswith("|"):
            block.append(md[i]); i += 1
        story += [md_table(block), Spacer(1, 6)]
        continue
    if ln.startswith("- "):
        flush_para()
        item = ln[2:]
        i += 1
        while i < len(md) and md[i].startswith("  ") and md[i].strip():
            item += " " + md[i].strip(); i += 1
        story.append(Paragraph(inline(item), BUL, bulletText="•"))
        continue
    if not ln.strip():
        flush_para(); i += 1
        continue
    para_buf.append(ln.strip()); i += 1
flush_para(); flush_charts()

# Chart index appendix
story.append(PageBreak())
idx = Paragraph("Appendix A. Chart index and data sources", H1); idx._toc_level = 0
story.append(idx)
rows_ = ["| Figure | File | Run type | Source |", "|---|---|---|---|"]
for sec, lst in charts.items():
    for pth, cap in lst:
        fig_no = cap.split(".")[0]
        kind = "Single run" if "SINGLE RUN" in cap else "Repeated"
        src = re.search(r"\((raw/[^)]*)\)", cap)
        rows_.append(f"| {fig_no} | `charts/{pth.name}` | {kind} | `{src[1].split(',')[0] if src else 'raw/'}` |")
story += [md_table(rows_), Spacer(1, 6)]
story.append(Paragraph("Charts were drawn with matplotlib directly from the raw CSV/JSON files listed; no value was transcribed by hand. "
                       "The chart palette is the dataviz reference slots 1–3 (blue, orange, aqua), validated for colour-vision deficiency. "
                       "Hollow markers mark individual runs, and every chart is accompanied by the data table it summarises. "
                       "Builder: <font name='Mono'>drivers/build_pdf.py</font>.", BASE))

doc = Doc(str(RUN / "benchmark-results.pdf"), pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=17 * mm, bottomMargin=15 * mm,
          title="BlackSpider benchmark results — run-20261205-r2", author="BlackSpider benchmark harness",
          subject="Offline benchmark of the blackspider cleaner pipeline", creator="drivers/build_pdf.py")
frame = Frame(MARGIN, 15 * mm, CONTENT_W, PAGE_H - 32 * mm, id="f", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
doc.addPageTemplates([PageTemplate(id="p", frames=[frame], onPage=on_page)])
doc.multiBuild(story)
print("wrote", RUN / "benchmark-results.pdf")
