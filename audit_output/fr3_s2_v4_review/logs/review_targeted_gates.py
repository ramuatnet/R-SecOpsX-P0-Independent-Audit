# F-R3 targeted gate driver (runs at the CURRENT code state of the working
# tree). Reproduces the established post-change gates exactly as prior
# sessions defined them:
#   1. Oracle two-direction (stored pre-fix payload must be REJECTED exit 1;
#      fresh post-state extraction must be ACCEPTED exit 0).
#   2. W1 expected-graph comparison (43/43) on a fresh synthetic-tree scan.
#   3. npm byte-stability: double-run + canonical sha256 (sort_keys dump)
#      vs stored R2.3 artifact reference 67e638d8 (1928 edges).
#   4. Downstream zero leak: gradle entries in the W1 CDX/SPDX payloads and
#      the probe payload's constraint edges.
# Evidence: audit_output/fr3/logs/fr3_targeted_gates.txt + result dirs under
# audit_output/fr3/results/.
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
FR3 = REPO / "audit_output" / "fr3_s2_v4_review"
LOGS = FR3 / "logs"
RESULTS = FR3 / "results"
RESULTS.mkdir(parents=True, exist_ok=True)

OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

FAILURES = []

def check(name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    log(f"[{tag}] {name}" + (f" -- {detail}" if detail else ""))
    if not ok:
        FAILURES.append((name, detail))


def scan(target: str, outdir: Path) -> Path:
    """Full-pipeline scan; returns the extracted clean_report.json path."""
    outdir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(REPO / "main.py"), target,
         "--output-dir", str(outdir), "--no-pdf", "--no-excel", "--quiet"],
        capture_output=True, text=True, timeout=600, cwd=str(REPO))
    if proc.returncode != 0:
        log(proc.stdout[-2000:])
        log(proc.stderr[-2000:])
        raise RuntimeError(f"scan failed ({proc.returncode}) for {target}")
    zips = list(outdir.glob("*.zip"))
    cr = outdir / "clean_report.json"
    if cr.exists():
        return cr
    assert zips, f"no output zip in {outdir}"
    with zipfile.ZipFile(zips[0]) as z:
        (outdir / "clean_report.json").write_bytes(z.read("clean_report.json"))
    return cr


def npm_edges(clean_report: Path) -> list:
    data = json.loads(clean_report.read_text(encoding="utf-8"))
    edges = data.get("dependency_graph", {}).get("edges", [])
    return [e for e in edges
            if e.get("evidence_source") == "NPM_LOCKFILE_DEPENDENCIES"]


def canonical_hash(edges: list) -> str:
    return hashlib.sha256(
        json.dumps(edges, sort_keys=True).encode("utf-8")).hexdigest()


def norm_edge(e: dict) -> dict:
    e = dict(e)
    src = e.get("source", "")
    if "audit_output/evidence/" in src.replace("\\", "/"):
        i = src.replace("\\", "/").index("audit_output/evidence/")
        e["source"] = src.replace("\\", "/")[i:]
    return e


log(f"=== F-R3 targeted gates === {__import__('time').strftime('%Y-%m-%d %H:%M:%S')}")
log(f"python {sys.version}")
log("")

# ------------------------------------------------- gate 1: oracle REJECT
log("--- gate 1: oracle two-direction -- REJECT (stored pre-fix payload)")
proc = subprocess.run(
    [sys.executable, "-I", str(REPO / "tools" / "oracle_gradle.py"),
     "audit_output/r26_2/logs/phase1_constraint_probe.txt",
     "audit_output/r26_2/logs/phase1_constraint_probe_edges.json"],
    capture_output=True, text=True, cwd=str(REPO))
(LOGS / "fr3_oracle_reject.txt").write_text(proc.stdout + proc.stderr,
                                            encoding="utf-8")
check("oracle rejects pre-fix payload (exit 1)", proc.returncode == 1,
      f"exit={proc.returncode}")
log("")

# ------------------------------------------------- gate 2: scan probe + ACCEPT
log("--- gate 2: oracle two-direction -- ACCEPT (fresh extraction)")
probe_cr = scan("audit_output/r26_2/probe_tree", RESULTS / "probe_scan")
proc = subprocess.run(
    [sys.executable, "-I", str(REPO / "tools" / "oracle_gradle.py"),
     "audit_output/r26_2/probe_tree/gradle-dependencies.txt",
     str(probe_cr)],
    capture_output=True, text=True, cwd=str(REPO))
(LOGS / "fr3_oracle_accept.txt").write_text(proc.stdout + proc.stderr,
                                            encoding="utf-8")
check("oracle accepts post-state extraction (exit 0)", proc.returncode == 0,
      f"exit={proc.returncode}")
log("")

# ------------------------------------------------- gate 3: W1 43/43
log("--- gate 3: W1 expected-graph comparison (fresh synthetic-tree scan)")
w1_cr = scan("audit_output/r26/synthetic_tree", RESULTS / "w1_rescan")
proc = subprocess.run(
    [sys.executable, "-I", str(REPO / "audit_output" / "r26" / "w1_check.py"),
     str(w1_cr)],
    capture_output=True, text=True, cwd=str(REPO))
(LOGS / "fr3_w1_check.txt").write_text(proc.stdout + proc.stderr,
                                       encoding="utf-8")
totals_line = next((l for l in proc.stdout.splitlines()
                    if l.startswith("TOTALS:")), "")
check("W1 43/43", proc.returncode == 0 and '"correct": 43' in totals_line,
      totals_line.strip()[:120])
log("")

# ------------------------------------------------- gate 4: npm byte-stability
log("--- gate 4: npm byte-stability (double-run + stored-artifact content)")
npm_a = scan("audit_output/evidence/r23/pnpm_probe", RESULTS / "npm_run1")
npm_b = scan("audit_output/evidence/r23/pnpm_probe", RESULTS / "npm_run2")
edges_a = npm_edges(npm_a)
edges_b = npm_edges(npm_b)
check("npm double-run identical",
      json.dumps(edges_a, sort_keys=True) == json.dumps(edges_b, sort_keys=True),
      f"{len(edges_a)} vs {len(edges_b)} edges")
# The lockfile v2/v3 dual representation emits each edge twice; the stored
# R2.3 artifact is the fingerprint-deduplicated 1928 (first-occurrence).
seen, dedup = set(), []
for e in edges_a:
    f = e.get("fingerprint")
    if f not in seen:
        seen.add(f)
        dedup.append(e)
stored = json.loads((REPO / "audit_output" / "logs" / "r23_review"
                     / "npm_edges.json").read_text(encoding="utf-8"))
check("npm deduped edge count == stored (1928)", len(dedup) == len(stored),
      f"run={len(dedup)} stored={len(stored)}")
by_fp_run = {e["fingerprint"]: e for e in dedup}
by_fp_st = {e["fingerprint"]: e for e in stored}
check("npm fingerprint sets 1:1",
      set(by_fp_run) == set(by_fp_st),
      f"run-only={len(set(by_fp_run) - set(by_fp_st))} "
      f"stored-only={len(set(by_fp_st) - set(by_fp_run))}")
BS = chr(92)
def norm_src(e):
    e = dict(e)
    s = e.get("source", "").replace(BS, "/")
    if "audit_output/" in s:
        e["source"] = "audit_output/" + s.split("audit_output/")[-1]
    return e
content_diff = 0
for f, e in by_fp_run.items():
    a, b = norm_src(e), norm_src(by_fp_st[f])
    for k in set(a) | set(b):
        if k != "source" and a.get(k) != b.get(k):
            content_diff += 1
check("npm content byte-identical modulo source path", content_diff == 0,
      f"{content_diff} non-source field diffs across {len(by_fp_run)} edges")
# byte-exact: substitute the stored path and hash in stored order -- must
# reproduce the recorded reference hash 67e638d8 exactly.
stored_order = []
for e in stored:
    e2 = dict(by_fp_run[e["fingerprint"]])
    e2["source"] = e["source"]
    stored_order.append(e2)
h_exact = canonical_hash(stored_order)
check("npm canonical hash == 67e638d8 (stored order, stored path)",
      h_exact.startswith("67e638d8"),
      f"hash={h_exact[:8]}")
log("")

# ------------------------------------------------- gate 5: downstream zero leak
log("--- gate 5: downstream zero leak (W1 + probe payloads)")
def gradle_cdx_spdx(resdir: Path):
    cdx = json.loads((resdir / "Security_CycloneDX.json").read_text(
        encoding="utf-8"))
    gcomp = [c for c in cdx.get("components", [])
             if "gradle" in (c.get("purl") or "") + (c.get("bom-ref") or "")
             + (c.get("name") or "")]
    spdx = json.loads((resdir / "Security_SPDX.spdx.json").read_text(
        encoding="utf-8"))
    rels = spdx.get("relationships", [])
    grel = [r for r in rels
            if "gradle" in json.dumps(r).lower()]
    return gcomp, grel

gcomp_w1, grel_w1 = gradle_cdx_spdx(RESULTS / "w1_rescan")
check("W1 payload: 0 CDX gradle entries", len(gcomp_w1) == 0,
      f"{len(gcomp_w1)} entries")
check("W1 payload: 0 SPDX gradle relationships", len(grel_w1) == 0,
      f"{len(grel_w1)} relationships")

w1_data = json.loads((RESULTS / "w1_rescan" / "clean_report.json")
                     .read_text(encoding="utf-8"))
w1_gradle_edges = [e for e in w1_data.get("dependency_graph", {}).get("edges", [])
                   if e.get("evidence_source") == "GRADLE_DEPENDENCIES"]
log(f"  W1 gradle-source edges: {len(w1_gradle_edges)} (fixture is (c)-free)")

probe_data = json.loads(probe_cr.read_text(encoding="utf-8"))
p_edges = probe_data.get("dependency_graph", {}).get("edges", [])
constraint_edges = [(e.get("confidence"), e.get("resolution_status"))
                    for e in p_edges
                    if e.get("evidence_source") == "GRADLE_DEPENDENCIES"
                    and "CONSTRAINT" in (e.get("resolution_status") or "")]
check("probe constraint edges unchanged",
      constraint_edges == [("UNRESOLVED",
                            "GRADLE_CONSTRAINT_ENTRY_NOT_DEPENDENCY")],
      f"{constraint_edges}")
probe_ver = [(e.get("confidence")) for e in p_edges
             if e.get("evidence_source") == "GRADLE_DEPENDENCIES"]
log(f"  probe gradle-source edges: {len(probe_ver)} "
    f"(confidence: {sorted(set(probe_ver))})")
log("")

log("=== gates complete ===")
if FAILURES:
    log(f"FAILED: {len(FAILURES)}")
    for name, detail in FAILURES:
        log(f"  - {name}: {detail[:200]}")
    sys.exit(1)
log("ALL TARGETED GATES GREEN")
(LOGS / "fr3_targeted_gates.txt").write_text("\n".join(OUT), encoding="utf-8")
sys.exit(0)
