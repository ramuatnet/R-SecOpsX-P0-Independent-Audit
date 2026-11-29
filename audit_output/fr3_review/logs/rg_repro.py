# Review reproduction instrument (read-only; writes under fr3_review/logs/).
# 1. O-RG-1: oracle parse_node on the real conflict+elision body.
# 2. Oracle skip-count for micrometer's no-left-version lines.
# 3. F-RG-1 minimal fixture: extractor (baseline code) vs oracle.
import importlib.util
import json
import re
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
LOGS = REPO / "audit_output" / "fr3_review" / "logs"
SCRATCH = REPO / "audit_output" / "fr3_review" / "scratch"
SCRATCH.mkdir(parents=True, exist_ok=True)

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

spec = importlib.util.spec_from_file_location("og", REPO / "tools" / "oracle_gradle.py")
og = importlib.util.module_from_spec(spec)
spec.loader.exec_module(og)

sys.path.insert(0, str(REPO))

log("=== 1. O-RG-1: oracle parse_node on the real mockito body ===")
real_body = "com.google.guava:guava:32.1.3-jre -> 33.4.0-jre (*)"
node = og.parse_node(real_body)
log(f"  parse_node({real_body!r}) -> {node}")
log(f"  => selected version keeps the (*) marker: "
    f"{node['version'] == '33.4.0-jre (*)'}")

log("")
log("=== 2. oracle skip-count for micrometer no-left-version lines ===")
mlines = (REPO / "audit_output" / "real_gradle" / "micrometer"
          / "raw_dependencies.txt").read_text(encoding="utf-8",
                                              errors="replace").splitlines()
TREE = re.compile(r"^[| +]*?(?:\+---|\\---) (.+)$")
skipped, parsed = 0, 0
skip_samples = []
for l in mlines:
    m = TREE.match(l)
    if not m:
        continue
    if "->" not in m.group(1):
        continue
    left = m.group(1).split(" -> ")[0].strip()
    if left.count(":") != 1:
        continue
    n = og.parse_node(m.group(1))
    if n is None:
        skipped += 1
        if len(skip_samples) < 4:
            skip_samples.append(l.strip()[:90])
    else:
        parsed += 1
log(f"  no-left-version tree lines: skipped_by_oracle={skipped} "
    f"parsed={parsed}")
for s in skip_samples:
    log(f"    skipped: {s}")

log("")
log("=== 3. F-RG-1 minimal fixture: extractor (baseline) vs oracle ===")
fixture = SCRATCH / "frg1_fixture"
fixture.mkdir(exist_ok=True)
(fixture / "gradle-dependencies.txt").write_text(
    "\n".join([
        "runtimeClasspath",
        "+--- com.google.googlejavaformat:google-java-format:1.27.0",
        "|    \\--- com.google.guava:guava:32.1.3-jre -> 33.4.0-jre (*)",
        "+--- com.google.auto:auto-common:1.2.2",
        "|    \\--- com.google.guava:guava:32.0.1-jre -> 33.4.0-jre (*)",
        "+--- com.google.guava:guava:33.4.0-jre (*)",
        "",
    ]),
    encoding="utf-8")

from analysis.lock_graph import gradle as gmod  # noqa: E402
r = gmod.extract(str(fixture / "gradle-dependencies.txt"))
log(f"  extractor status: {r['graph_status']} | edges: {len(r['edges'])}")
for e in r["edges"]:
    log(f"    edge: {e.get('parent_name')} -> {e.get('child_name')} "
        f"child_version={e.get('child_version')!r} "
        f"confidence={e.get('confidence')} "
        f"status={e.get('resolution_status')!r} "
        f"fp={'fingerprint' in e}")
proc_tallies = r.get("tallies")
log(f"  tallies: {json.dumps(proc_tallies) if proc_tallies else '{}'}")

exp, exp_unres, exp_cons, direct = og.expected_edges(
    str(fixture / "gradle-dependencies.txt"))
log(f"  oracle expected VERIFIED: {sorted(exp)}")
log(f"  oracle direct declarations: {direct}")

(LOGS / "rg_repro.txt").write_text("\n".join(OUT), encoding="utf-8")
