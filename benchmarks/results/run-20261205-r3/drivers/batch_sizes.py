"""Per-batch raw line counts from the batch-probe integrity manifests (same logic as r2), then trims scratch."""
import glob, json, os, statistics as st, sys
d0 = sys.argv[1]
out = {}
for d in sorted(glob.glob(os.path.join(d0, "scratch", "*"))):
    m = os.path.join(d, "out", "integrity_manifest.jsonl")
    if not os.path.exists(m):
        continue
    per = {}
    for l in open(m):
        r = json.loads(l)
        if r.get("kind") == "batch" and r["stream"].startswith("raw:"):
            per.setdefault(r["stream"], []).append(r["line_count"])
    out[os.path.basename(d).split("-")[0]] = {s: {"batches": len(v), "lines_total": sum(v), "lines_per_batch_mean": st.fmean(v),
                                                  "lines_per_batch_min": min(v), "lines_per_batch_max": max(v)} for s, v in per.items()}
json.dump(out, open(os.path.join(d0, "batch_sizes.json"), "w"), indent=1)
for root, _, files in os.walk(os.path.join(d0, "scratch")):
    for fn in files:
        if fn != "integrity_manifest.jsonl" and not (fn.startswith("cleaner.") and fn.endswith(".log")):
            os.remove(os.path.join(root, fn))
print(len(out), "runs")
