"""Compare the overnight full-regression failure identities against the
established baseline (audit_output/h1_ff/logs/ff_failure_ids_norm.txt,
sha256[:16] f62c7e25).  Normalization: strip 'FAILED ' prefixes, drop any
duration decoration, sort.
"""
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
log = (HERE / "full_run.log").read_text(encoding="utf-8", errors="replace")
baseline_path = HERE.parent.parent / "h1_ff" / "logs" / "ff_failure_ids_norm.txt"
baseline = [l.strip() for l in baseline_path.read_text(
    encoding="utf-8").splitlines() if l.strip()]


def norm(ids):
    out = set()
    for i in ids:
        i = i.strip()
        i = re.sub(r"^FAILED\s+", "", i)
        i = re.sub(r"\s+\(\d+\.\d+s\)$", "", i)  # duration decoration
        out.add(i)
    return out


failed = re.findall(r"^FAILED\s+(\S+)", log, flags=re.M)
got = norm(failed)
base = norm(baseline)
print(f"baseline identities: {len(base)} (file sha256[:16] "
      f"{__import__('hashlib').sha256(baseline_path.read_bytes()).hexdigest()[:16]})")
print(f"this run FAILED lines: {len(failed)} -> normalized unique: {len(got)}")
only_base = sorted(base - got)
only_got = sorted(got - base)
print(f"identical: {base == got}")
if only_base:
    print("MISSING vs baseline (fixed or not hit):")
    for i in only_base:
        print("  -", i)
if only_got:
    print("NEW vs baseline (regressions):")
    for i in only_got:
        print("  +", i)
summary = re.search(r"(\d+) failed, (\d+) passed, (\d+) skipped", log)
if summary:
    print(f"counts: failed={summary.group(1)} passed={summary.group(2)} "
          f"skipped={summary.group(3)}")
exit_match = re.search(r"^EXIT=(\d+)$", log, flags=re.M)
print(f"exit code: {exit_match.group(1) if exit_match else 'NOT RECORDED'}")
sys.exit(0 if base == got else 1)
