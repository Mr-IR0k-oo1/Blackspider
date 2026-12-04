"""run-20261205-r3: trace_drain for 16-line traces only (3 reps). The 160/1600-line cases of the
r2 driver were invalid (rotated archives not read); followup_checks.py covers rotation instead."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import reliability_detection as R  # noqa: E402
from runners.common import write_json  # noqa: E402
out = Path(sys.argv[1])
write_json(out / "trace_drain.json", [R.trace_drain(rep, 16) for rep in range(3)])
