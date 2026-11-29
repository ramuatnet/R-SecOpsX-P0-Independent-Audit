"""R2.6 W2 driver (validation-only instrument; outside production/test paths).

Re-scans every available real ecosystem benchmark through the COMPLETE
R-SecOpsX scan pipeline (python main.py <target>), recording for each:
repository identity, evidence class, input file SHA-256s, scan command,
exit code, package counts, direct/transitive counts, verified/ambiguous/
unresolved edge counts by evidence_source, join statistics, provenance
statistics, vulnerability counts, and output artifact locations.

PDF generation is enabled only for nodegoat and railsgoat (the W3
cross-format real payloads); the others run --no-pdf for runtime.

Usage:  python -I w2_rescan.py [--only name1,name2]
"""

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

R26 = Path(__file__).resolve().parent
REPO = R26.parent.parent          # audit_output/r26 -> repo root
LOGS = R26 / "logs"
RESULTS = R26 / "results"
LOGS.mkdir(exist_ok=True)
RESULTS.mkdir(exist_ok=True)

EVIDENCE_FILE_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "uv.lock", "Pipfile.lock", "dependency-tree.txt", "gradle-dependencies.txt",
    "gradle.lockfile", "go-mod-graph.txt", "go.mod", "go.sum",
    "Cargo.lock", "Cargo.toml", "Gemfile.lock", "Gemfile",
    "packages.lock.json", "project.assets.json", "packages.config",
    "Directory.Packages.props", "package.json", "pom.xml", "build.gradle",
}

# (name, target, evidence_class, pdf)
BENCHMARKS = [
    ("nodegoat",      r"D:\data\Code test\prodtest\NodeGoat-master", "REAL (project source + committed lockfiles)", True),
    ("juiceshop",     r"D:\data\Code test\prodtest\juice-shop-git", "REAL (project source + committed lockfiles)", False),
    ("pnpm_probe",    str(REPO / "audit_output/evidence/r23/pnpm_probe"), "TOOL-GENERATED (pnpm 11.10.0 import of NodeGoat package-lock.json; disclosed R2.3)", False),
    ("yarn_sk1",      str(REPO / "audit_output/evidence/r23/probe_sk1"), "REAL (project yarn.lock, committed probe evidence)", False),
    ("yarn_sk2",      str(REPO / "audit_output/evidence/r23/probe_sk2"), "REAL (project yarn.lock, committed probe evidence)", False),
    ("yarn_oa",       str(REPO / "audit_output/evidence/r23/probe_oa"), "REAL (project yarn.lock, committed probe evidence)", False),
    ("yarn_auto",     str(REPO / "audit_output/evidence/r23/probe_auto"), "REAL (project yarn.lock, committed probe evidence)", False),
    ("dvap_poetry",   r"D:\data\Code test\prodtest\DVAP-main", "REAL (project poetry.lock)", False),
    ("flask_uv",      r"D:\data\Code test\prodtest\flask", "REAL (project uv.lock)", False),
    ("maven_trees",   str(REPO / "audit_output/evidence/maven"), "TOOL-GENERATED (real mvn dependency:tree output, committed R2.2 evidence)", False),
    ("crapi_go",      r"D:\data\Code test\prodtest\crAPI", "REAL (project go.mod/go.sum)", False),
    ("wrongsecrets",  r"D:\data\Code test\prodtest\wrongsecrets-master", "REAL (project go.mod/go.sum)", False),
    ("railsgoat",     r"D:\data\Code test\prodtest\railsgoat-main", "REAL (project Gemfile.lock, genuine Bundler output)", True),
    ("semkernel",     r"D:\data\Code test\prodtest\AI Benchmarks\semantic-kernel-main\dotnet", "REAL (Directory.Packages.props CPM)", False),
    ("autogen",       r"D:\data\Code test\prodtest\AI Benchmarks\autogen-main\autogen-main\dotnet", "REAL (Directory.Packages.props CPM)", False),
    ("rust_project",  str(REPO / "rust"), "REAL (project Cargo.lock, format 4)", False),
    ("corpus_crates", str(REPO / "tests/vuln-test-corpus/sca/crates/vulnerable"), "REAL (committed test-corpus Cargo.lock)", False),
    ("corpus_ruby",   str(REPO / "tests/vuln-test-corpus/sca/rubygems/vulnerable"), "REAL (committed test-corpus Gemfile.lock)", False),
    ("corpus_rails",  str(REPO / "tests/vuln-test-corpus/sca/rubygems/vulnerable_rails_stack"), "REAL (committed test-corpus Gemfile.lock)", False),
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def evidence_files(target):
    found = {}
    for p in Path(target).rglob("*"):
        if p.is_file() and p.name in EVIDENCE_FILE_NAMES:
            rel = str(p).replace(str(target), "", 1)
            try:
                found[rel] = {"sha256": sha256(p), "bytes": p.stat().st_size}
            except OSError:
                found[rel] = {"sha256": "UNREADABLE", "bytes": None}
    return found


def summarize(outdir, name, target, evidence_class, cmd, exit_code, seconds):
    outdir = Path(outdir)
    summary = {"benchmark": name, "target": target,
               "evidence_class": evidence_class,
               "command": cmd, "exit_code": exit_code,
               "seconds": round(seconds, 1),
               "inputs": evidence_files(target),
               "outputs": sorted(p.name for p in outdir.iterdir()) if outdir.exists() else []}
    cr = outdir / "clean_report.json"
    if cr.exists():
        d = json.loads(cr.read_text(encoding="utf-8"))
        dg = d.get("dependency_graph") or {}
        edges = dg.get("edges") or []
        by_src = {}
        for e in edges:
            k = e.get("evidence_source")
            s = by_src.setdefault(k, {"total": 0, "VERIFIED": 0,
                                      "AMBIGUOUS": 0, "UNRESOLVED": 0,
                                      "OTHER": 0, "provenance_edges": 0})
            s["total"] += 1
            conf = e.get("confidence")
            s[conf if conf in ("VERIFIED", "AMBIGUOUS", "UNRESOLVED") else "OTHER"] += 1
            if e.get("qualifiers"):
                s["provenance_edges"] += 1
        sbom = d.get("sbom") or []
        eco_counts = {}
        dt = {}
        for r in sbom:
            eco_counts[r.get("ecosystem")] = eco_counts.get(r.get("ecosystem"), 0) + 1
            k = (r.get("ecosystem"), r.get("dependency_type"))
            dt[k] = dt.get(k, 0) + 1
        vsum = sum(len(r.get("vulnerabilities") or []) for r in sbom)
        hq = d.get("heuristic_dependency_candidates") or {}
        summary.update({
            "graph_status": dg.get("graph_status"),
            "verified_edge_count": dg.get("verified_edge_count"),
            "edges_total": len(edges),
            "by_evidence_source": by_src,
            "join": {k: v for k, v in (d.get("verified_edge_join") or {}).items()
                     if k not in ("disclosure",)},
            "sbom_total": len(sbom),
            "sbom_by_ecosystem": eco_counts,
            "sbom_direct_transitive": {f"{a}/{b}": c for (a, b), c in sorted(dt.items(), key=str)},
            "vulnerability_count": vsum,
            "heuristic_candidates": hq.get("count") if isinstance(hq, dict) else None,
        })
    else:
        summary["error"] = "clean_report.json missing"
    out = RESULTS / f"w2_{name}_summary.json"
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    return summary


def main():
    only = None
    if "--only" in sys.argv:
        only = set(sys.argv[sys.argv.index("--only") + 1].split(","))
    for name, target, evidence_class, pdf in BENCHMARKS:
        if only and name not in only:
            continue
        outdir = RESULTS / f"w2_scan_{name}"
        cmd = [sys.executable, "main.py", target, "--output-dir", str(outdir)]
        if not pdf:
            cmd.append("--no-pdf")
        print(f"=== {name}: {target}", flush=True)
        t0 = time.time()
        log = LOGS / f"w2_{name}.log"
        with open(log, "w", encoding="utf-8") as lf:
            rc = subprocess.run(cmd, cwd=str(REPO), stdout=lf,
                                stderr=subprocess.STDOUT).returncode
        dt = time.time() - t0
        s = summarize(outdir, name, target, evidence_class,
                      " ".join(cmd), rc, dt)
        print(f"    exit={rc} {dt:.0f}s edges={s.get('edges_total')} "
              f"sbom={s.get('sbom_total')} join_parented="
              f"{(s.get('join') or {}).get('parented')}", flush=True)


if __name__ == "__main__":
    main()
