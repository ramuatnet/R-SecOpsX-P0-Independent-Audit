# Real-Gradle evidence driver (A2). Run from anywhere; paths are absolute.
# Sequence per project (mockito, micrometer):
#   1. gradlew.bat --version  (downloads/verifies the pinned wrapper
#      distribution; mockito's wrapper validates distributionSha256Sum)
#   2. wrapper properties + checksums recorded
#   3. gradlew.bat --console=plain :<core>:dependencies  -> raw report
#      (ALL configurations of the representative subproject)
#   4. raw output copied as gradle-dependencies.txt into a scan dir
#   5. full-pipeline scan (main.py) -> clean report
#   6. independent oracle (tools/oracle_gradle.py) on the real report
#   7. payload semantic checks: (c)/(n)/resolved tallies, configurations,
#      CDX/SPDX gradle behavior, verified_edge_join gradle participation
# Everything preserved under audit_output/real_gradle/.
# NOTE: only evidence generation + scans; NO repo modifications.
import json
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
RG = REPO / "audit_output" / "real_gradle"
PROJECTS = RG / "projects"
LOGS = RG / "logs"
LOGS.mkdir(parents=True, exist_ok=True)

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


def gradlew(project: Path, args: list[str], outfile: Path | None = None,
            timeout: int = 1800) -> int:
    """Run the project's own wrapper; capture/tee output."""
    cmd = ["cmd", "/c", "gradlew.bat", "--console=plain"] + args
    if outfile:
        with open(outfile, "w", encoding="utf-8", errors="replace") as fh:
            proc = subprocess.run(cmd, cwd=str(project), stdout=fh,
                                  stderr=subprocess.STDOUT, timeout=timeout)
    else:
        proc = subprocess.run(cmd, cwd=str(project), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout,
                              text=True, encoding="utf-8", errors="replace")
    return proc.returncode


def scan(target: Path, outdir: Path) -> Path:
    outdir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(REPO / "main.py"), str(target),
         "--output-dir", str(outdir), "--no-pdf", "--no-excel", "--quiet"],
        capture_output=True, text=True, timeout=900, cwd=str(REPO))
    log(f"    scan exit={proc.returncode}")
    if proc.returncode != 0:
        log("    " + (proc.stderr[-1500:] if proc.stderr else ""))
        raise RuntimeError(f"scan failed for {target}")
    zips = list(outdir.glob("*.zip"))
    cr = outdir / "clean_report.json"
    if cr.exists():
        return cr
    assert zips, f"no output zip in {outdir}"
    with zipfile.ZipFile(zips[0]) as z:
        (outdir / "clean_report.json").write_bytes(z.read("clean_report.json"))
    return cr


log(f"=== real-Gradle evidence driver === {time.strftime('%Y-%m-%d %H:%M:%S')}")
log(f"python {sys.version}")

PROJECT_SPECS = [
    ("mockito", "mockito-core"),
    ("micrometer", "micrometer-core"),
]

for name, subproject in PROJECT_SPECS:
    log("")
    log(f"==== project: {name} ({subproject}) ====")
    proj = PROJECTS / name
    pdir = RG / name
    pdir.mkdir(parents=True, exist_ok=True)

    # -- 1/2: wrapper version + properties
    (pdir / "gradle-wrapper.properties").write_text(
        (proj / "gradle" / "wrapper" / "gradle-wrapper.properties")
        .read_text(encoding="utf-8"), encoding="utf-8")
    rc = gradlew(proj, ["--version"], outfile=pdir / "gradle_version.txt")
    check(f"{name}: gradlew --version exit 0", rc == 0, f"exit={rc}")
    head = "\n".join((pdir / "gradle_version.txt").read_text(
        encoding="utf-8", errors="replace").splitlines()[:8])
    log(head)
    log("")

    # -- 3: real dependency report (all configurations of the subproject)
    raw = pdir / "raw_dependencies.txt"
    rc = gradlew(proj, [f":{subproject}:dependencies"], outfile=raw)
    check(f"{name}: ':<core>:dependencies' exit 0", rc == 0, f"exit={rc}")
    text = raw.read_text(encoding="utf-8", errors="replace")
    log(f"    raw report: {len(text)} chars, {text.count(chr(10))} lines")
    configs = [l for l in text.splitlines() if l.endswith("Classpath")
               or l.endswith("Configs") or "RuntimeClasspath" in l
               or "CompileClasspath" in l][:12]
    log(f"    configuration headers (sample): {configs[:6]}")
    log("")

    # -- 4: scanner-discoverable copy
    scandir = pdir / "scan_input"
    scandir.mkdir(exist_ok=True)
    shutil.copyfile(raw, scandir / "gradle-dependencies.txt")

    # -- 5: full-pipeline scan
    cr = scan(scandir, pdir / "scan")
    data = json.loads(cr.read_text(encoding="utf-8"))
    edges = [e for e in data["dependency_graph"]["edges"]
             if e.get("evidence_source") == "GRADLE_DEPENDENCIES"]
    conf = {}
    statuses = {}
    cfgs = set()
    for e in edges:
        conf[e.get("confidence")] = conf.get(e.get("confidence"), 0) + 1
        s = e.get("resolution_status") or "RESOLVED"
        statuses[s] = statuses.get(s, 0) + 1
        q = (e.get("qualifiers") or {}).get("configuration")
        if q:
            cfgs.add(q)
    log(f"    gradle edges: {len(edges)} | confidence: {conf}")
    log(f"    resolution_status: {statuses}")
    log(f"    configurations seen: {sorted(cfgs)}")

    # -- 6: independent oracle on the REAL report
    proc = subprocess.run(
        [sys.executable, "-I", str(REPO / "tools" / "oracle_gradle.py"),
         str(scandir / "gradle-dependencies.txt"), str(cr)],
        capture_output=True, text=True, cwd=str(REPO))
    (LOGS / f"oracle_{name}.txt").write_text(proc.stdout + proc.stderr,
                                             encoding="utf-8")
    check(f"{name}: independent oracle PASS (exit 0)", proc.returncode == 0,
          f"exit={proc.returncode}; "
          + next((l for l in proc.stdout.splitlines()
                  if l.startswith("ORACLE RESULT")), ""))

    # -- 7: payload behaviour: CDX/SPDX + join
    cdx = json.loads((pdir / "scan" / "Security_CycloneDX.json")
                     .read_text(encoding="utf-8"))
    gcomp = [c for c in cdx.get("components", [])
             if "gradle" in (c.get("purl") or "").lower()
             or "gradle" in (c.get("bom-ref") or "").lower()]
    spdx = json.loads((pdir / "scan" / "Security_SPDX.spdx.json")
                      .read_text(encoding="utf-8"))
    grel = [r for r in spdx.get("relationships", [])
            if "gradle" in json.dumps(r).lower()]
    join = data.get("verified_edge_join") or {}
    log(f"    CDX gradle-string components: {len(gcomp)} | "
        f"SPDX gradle-string rels: {len(grel)}")
    log(f"    verified_edge_join keys: "
        f"{list(join)[:6] if isinstance(join, dict) else type(join)}")
    # VERIFIED gradle edges' purls use pkg:maven/ (maven coordinates) --
    # CDX/SPDX gradle-string counts are expected to be 0 on that basis;
    # the maven-coordinate components ARE expected. Record both.
    mcomp = [c for c in cdx.get("components", [])
             if (c.get("purl") or "").startswith("pkg:maven/")
             and any(c.get("name") == e.get("child_name")
                     for e in edges if e.get("confidence") == "VERIFIED")]
    log(f"    CDX components matching VERIFIED gradle child names: "
        f"{len(mcomp)}")
    check(f"{name}: every VERIFIED edge carries a fingerprint",
          all(("fingerprint" in e) for e in edges
              if e.get("confidence") == "VERIFIED"),
          f"{sum(1 for e in edges if e.get('confidence') == 'VERIFIED')} "
          f"VERIFIED edges")

    (pdir / "gradle_edges.json").write_text(
        json.dumps(edges, indent=1), encoding="utf-8")
    shutil.copyfile(cr, pdir / "clean_report.json")

log("")
log("=== evidence generation complete ===")
if FAILURES:
    log(f"FAILED: {len(FAILURES)}")
    for name, detail in FAILURES:
        log(f"  - {name}: {detail[:200]}")
    sys.exit(1)
log("ALL REAL-GRADLE GATES GREEN")
(RG / "driver_run.txt").write_text("\n".join(OUT), encoding="utf-8")
sys.exit(0)
