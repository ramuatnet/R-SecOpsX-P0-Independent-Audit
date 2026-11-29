"""R2.2 final review (read-only): regenerate extractor edges for oracle runs.

Writes VERIFIED-filtered edge lists (oracle contract) to audit_output/r22_review/tmp/.
No repository file is modified; inputs are passed as paths.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analysis.lock_graph import registry  # noqa: E402

TMP = Path(__file__).resolve().parent / "tmp"
TMP.mkdir(exist_ok=True)

JOBS = [
    ("maven_bench", ROOT / "audit_output/evidence/maven/benchmarkjava-tree.txt"),
    ("maven_webgoat", ROOT / "audit_output/evidence/maven/webgoat-tree.txt"),
    ("poetry_dvap", Path(r"D:\data\Code test\prodtest\Damn-Vulnerable-RESTaurant-API-Game-main\poetry.lock")),
    ("uv_flask", Path(r"D:\data\Code test\prodtest\flask\uv.lock")),
]

GRADLE_FIXTURE = """\
> Task :app:dependencies

runtimeClasspath
+--- com.fasterxml.jackson.core:jackson-databind:2.13.0
|    +--- com.fasterxml.jackson.core:jackson-core:2.13.0
|    \\--- com.fasterxml.jackson.core:jackson-annotations:2.13.0
\\--- org.slf4j:slf4j-api:1.7.32

testRuntimeClasspath
+--- org.junit.jupiter:junit-jupiter:5.8.2
|    \\--- org.junit.jupiter:junit-jupiter-api:5.8.2
\\--- com.fasterxml.jackson.core:jackson-databind:2.13.0
|    \\--- com.fasterxml.jackson.core:jackson-core:2.13.0
"""


def dump(name, result, verified_only):
    edges = result.get("edges", [])
    if verified_only:
        edges = [e for e in edges if e.get("confidence") == "VERIFIED"]
    (TMP / f"{name}_edges.json").write_text(
        json.dumps(edges, indent=1), encoding="utf-8")
    return edges


summary = []
for name, path in JOBS:
    if not path.exists():
        summary.append((name, "MISSING INPUT", path))
        continue
    result = registry.extract_for_file(str(path))
    edges = dump(name, result, verified_only=True)
    summary.append((name, result["graph_status"],
                    f"edges={len(result['edges'])} verified={len(edges)} "
                    f"tallies={result['tallies']}"))

# Gradle fixture: same text the test suite pins (tests/test_lock_graph_gradle.py RUNTIME)
fx = TMP / "gradle-fixture.txt"
fx.write_text(GRADLE_FIXTURE, encoding="utf-8")
result = registry.extract_for_file(str(fx))
edges = dump("gradle_fixture", result, verified_only=True)
summary.append(("gradle_fixture", result["graph_status"],
                f"edges={len(result['edges'])} verified={len(edges)} "
                f"tallies={result['tallies']}"))

for row in summary:
    print(" | ".join(str(x) for x in row))
