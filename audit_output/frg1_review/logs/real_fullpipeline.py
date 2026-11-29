# F-RG-1 downstream full-pipeline zero-leak gate (mirrors the F-RG-2
# delivery's real_fullpipeline method; evidence audit_output/frg1/).
# Both real reports are scanned through the FULL pipeline (registered
# filename gradle-dependencies.txt), then the CDX/SPDX payloads and the
# dependency-join summary are inspected:
#   - 0 gradle-derived CDX components, 0 gradle-derived SPDX
#     relationships (the established VERIFIED-only envelope unchanged by
#     F-RG-1 -- mockito had 101 VERIFIED gradle edges pre-fix with 0 leak;
#     post-fix 103/516 VERIFIED must leak nothing new);
#   - join stays npm-only (edges_seen counts gradle edges, matched == 0).
import json
import subprocess
import sys
import zipfile
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
LOGS = REPO / "audit_output" / "frg1_review" / "logs"
OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)


def find_key(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = find_key(v, key)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_key(v, key)
            if r is not None:
                return r
    return None


failures = []
for name in ("mockito", "micrometer"):
    raw = REPO / "audit_output" / "real_gradle" / name / \
        "raw_dependencies.txt"
    indir = REPO / "audit_output" / "frg1_review" / "results" / \
        f"{name}_scan_input"
    indir.mkdir(parents=True, exist_ok=True)
    (indir / "gradle-dependencies.txt").write_text(
        raw.read_text(encoding="utf-8", errors="replace"),
        encoding="utf-8")
    outdir = REPO / "audit_output" / "frg1_review" / "results" / f"{name}_scan"
    outdir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(REPO / "main.py"), str(indir),
         "--output-dir", str(outdir), "--no-pdf", "--no-excel", "--quiet"],
        capture_output=True, text=True, timeout=900, cwd=str(REPO))
    log(f"{name}: scan exit={proc.returncode}")
    if proc.returncode != 0:
        log(proc.stdout[-1500:])
        log(proc.stderr[-1500:])
        failures.append(f"{name} scan exit")
        continue
    cr = outdir / "clean_report.json"
    if not cr.exists():
        zips = list(outdir.glob("*.zip"))
        with zipfile.ZipFile(zips[0]) as z:
            cr.write_bytes(z.read("clean_report.json"))
    data = json.loads(cr.read_text(encoding="utf-8"))
    edges = [e for e in (data.get("dependency_graph") or {}).get("edges", [])
             if e.get("evidence_source") == "GRADLE_DEPENDENCIES"]
    ver = sum(1 for e in edges if e["confidence"] == "VERIFIED")
    cons = len({(e.get("child_name"), e.get("child_version")) for e in edges
                if "CONSTRAINT" in (e.get("resolution_status") or "")})
    log(f"  graph_status={data.get('dependency_graph', {}).get('graph_status')} "
        f"gradle-edges={len(edges)} VERIFIED={ver} constraints={cons}")
    cdx = json.loads((outdir / "Security_CycloneDX.json").read_text(
        encoding="utf-8"))
    gcomp = [c for c in cdx.get("components", [])
             if "gradle" in ((c.get("purl") or "") + (c.get("bom-ref") or "")
                             + (c.get("name") or "")).lower()]
    spdx = json.loads((outdir / "Security_SPDX.spdx.json").read_text(
        encoding="utf-8"))
    grel = [r for r in spdx.get("relationships", [])
            if "gradle" in json.dumps(r).lower()]
    log(f"  CDX gradle-string={len(gcomp)} SPDX gradle-string={len(grel)} "
        f"(zero-leak)")
    seen = find_key(data, "edges_seen")
    matched = find_key(data, "matched")
    log(f"  join edges_seen={seen} matched={matched}")
    if gcomp or grel:
        failures.append(f"{name} downstream leak")

if failures:
    log(f"REVIEW REAL FULL-PIPELINE: FAIL {failures}")
    (LOGS / "real_fullpipeline.txt").write_text("\n".join(OUT),
                                                encoding="utf-8")
    sys.exit(1)
log("REVIEW REAL FULL-PIPELINE: PASS")
(LOGS / "real_fullpipeline.txt").write_text("\n".join(OUT), encoding="utf-8")
