"""R2.2 final review (read-only): targeted behavior probes.

Each probe writes its evidence into stdout; tmp inputs live in audit_output/r22_review/tmp/.
Nothing in the repository is modified.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from analysis.lock_graph import maven, gradle, registry  # noqa: E402
from scanner.purl import purl  # noqa: E402

TMP = Path(__file__).resolve().parent / "tmp"


def write_tmp(name, text):
    p = TMP / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def probe(title, fn):
    print(f"\n=== {title} ===")
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        print(f"PROBE-ERROR: {exc!r}")


def p1_classifier_standard_line():
    """Standard 5-part scoped line from the REAL WebGoat tree."""
    line = "+- org.springframework.boot:spring-boot-starter-logging:jar:4.1.0:compile"
    ident = maven._parse_coordinate(line[3:])
    print("identity:", json.dumps(ident))
    tree = ("org.owasp.webgoat:webgoat:jar:2026.2-SNAPSHOT\n" + line + "\n")
    r = maven.extract(write_tmp("probe1.txt", tree))
    print("edge qualifiers:", json.dumps(r["edges"][0]["qualifiers"]))
    print("child_purl:", r["edges"][0]["child_purl"])


def p2_depth_labels():
    """source_location depth vs true depth on real '|  |  ' lines."""
    wg = (ROOT / "audit_output/evidence/maven/webgoat-tree.txt").read_text(
        encoding="utf-8")
    r = registry.extract_for_file(write_tmp("dependency-tree.txt", wg))
    for e in r["edges"][:0]:
        pass
    deep = [e for e in r["edges"] if "depth" in e["source_location"]]
    import re as _re
    n_inflated = 0
    samples = []
    for raw in wg.splitlines():
        s = raw.rstrip()
        if s.startswith("|  |") and ("+- " in s or "\\- " in s):
            # true depth: count 3-char slots (mvn decoration)
            prefix = s.split("+- ")[0].split("\\- ")[0]
            true_depth = ((len(prefix) + 2) // 3) + 0 or (len(prefix) // 3 + 1)
            samples.append((prefix, s[:40], len(prefix)))
            n_inflated += 1
    print(f"lines with pipe-adjacent ancestor slots in real WebGoat tree: {n_inflated}")
    for prefix, snippet, ln in samples[:4]:
        print(f"  prefix={prefix!r} len={ln} -> extractor formula: "
              f"1+{prefix.count('|')}+{prefix.count(' ')}//3="
              f"{1 + prefix.count('|') + prefix.count(' ') // 3} "
              f"(true slot count: {ln // 3 + 1})")
    e0 = [e for e in deep if "depth 4" in e["source_location"]]
    print("edges labelled 'depth 4':", len(e0))
    if e0:
        print("  sample source_location:", e0[0]["source_location"])


def p3_gradle_conflict_star():
    """Real Gradle combined marker: conflict + (*) on the same line."""
    tree = ("runtimeClasspath\n"
            "+--- parent:lib:1.0\n"
            "|    \\--- shared:lib:1.0.0 -> 2.0.0 (*)\n")
    r = gradle.extract(write_tmp("probe3.txt", tree))
    print("graph_status:", r["graph_status"])
    for e in r["edges"]:
        print("edge:", e["parent_name"], "->", e["child_name"],
              "@", repr(e["child_version"]), "conf:", e["confidence"],
              "quals:", json.dumps(e["qualifiers"]))


def p4_gradle_n_marker():
    """(n) = NOT resolved; docstring claims it is 'disclosed'."""
    tree = ("runtimeClasspath\n"
            "+--- parent:lib:1.0\n"
            "|    \\--- broken:lib:1.0 (n)\n")
    r = gradle.extract(write_tmp("probe4.txt", tree))
    print("graph_status:", r["graph_status"])
    for e in r["edges"]:
        print("edge:", e["child_name"], "@", repr(e["child_version"]),
              "conf:", e["confidence"], "quals:", json.dumps(e["qualifiers"]),
              "res_status:", repr(e["resolution_status"]))


def p5_maven_console_multiroot():
    """Full-console aggregator capture: [INFO] + plugin headers + separators."""
    tree = (
        "[INFO] Scanning for projects...\n"
        "[INFO] ------------------------------------------------------------------------\n"
        "[INFO] --- maven-dependency-plugin:3.6.0:tree (default-cli) @ module-a ---\n"
        "[INFO] com.example:module-a:jar:1.0\n"
        "[INFO] +- com.example:dep-one:jar:2.0:compile\n"
        "[INFO] ------------------------------------------------------------------------\n"
        "[INFO] --- maven-dependency-plugin:3.6.0:tree (default-cli) @ module-b ---\n"
        "[INFO] com.example:module-b:jar:1.0\n"
        "[INFO] \\- com.example:dep-two:jar:3.0:runtime\n"
        "[INFO] BUILD SUCCESS\n"
    )
    r = maven.extract(write_tmp("probe5.txt", tree))
    print("graph_status:", r["graph_status"])
    print("edges:", len(r["edges"]))
    print("limitations:", r["limitations"][:2])


def p6_maven_appendoutput_multiroot():
    """appendOutput-style clean concatenation of two module trees."""
    tree = (
        "com.example:module-a:jar:1.0\n"
        "+- com.example:dep-one:jar:2.0:compile\n"
        "com.example:module-b:jar:1.0\n"
        "\\- com.example:dep-two:jar:3.0:runtime\n"
    )
    r = maven.extract(write_tmp("probe6.txt", tree))
    print("graph_status:", r["graph_status"], "edges:", len(r["edges"]))
    for e in r["edges"]:
        print(" ", e["parent_name"], "->", e["child_name"],
              "| root:", e["qualifiers"].get("root"))


def p7_maven_verbose_conflict_marker():
    """Verbose-tree '(version omitted for conflict ...)' suffix handling."""
    tree = (
        "com.example:app:jar:1.0.0\n"
        "+- com.example:lib:jar:1.0:compile (version omitted for conflict with 2.0.0)\n"
    )
    r = maven.extract(write_tmp("probe7.txt", tree))
    print("graph_status:", r["graph_status"], "edges:", len(r["edges"]))
    for e in r["edges"]:
        print(" edge:", e["child_name"], "@", repr(e["child_version"]),
              "conf:", e["confidence"])
    print("tallies:", r["tallies"], "limitations:", r["limitations"][:2])


def p8_purl_authority():
    print("npm scoped   :", purl("@scope/pkg", "1.0.0", "npm"))
    print("npm unscoped :", purl("express", "4.17.4", "npm"))
    print("maven ga     :", purl("com.example:lib-a", "2.0.0", "maven"))
    print("garbage ver  :", purl("shared:lib", "2.0.0 (*)", "maven"))
    print("unknown ecos :", purl("x", "1.0", "not-an-ecosystem"))


def p9_webgoat_optional_real():
    """The REAL (optional) line: lombok, from the freshly generated WebGoat tree."""
    wg = (ROOT / "audit_output/evidence/maven/webgoat-tree.txt").read_text(
        encoding="utf-8")
    r = registry.extract_for_file(write_tmp("dependency-tree.txt", wg))
    hits = [e for e in r["edges"] if e["child_name"] == "org.projectlombok:lombok"]
    for e in hits:
        print("lombok edge:", e["child_version"], "scope:", e["scope"],
              "declared:", e["qualifiers"].get("scope_declared"),
              "conf:", e["confidence"])


def p10_gradle_star_only():
    """(*) without conflict (covered by suite) — sanity through the real API."""
    tree = ("runtimeClasspath\n"
            "+--- parent-one:lib:1.0\n"
            "|    \\--- shared:lib:5.0.0\n"
            "\\--- parent-two:lib:1.0\n"
            "     \\--- shared:lib:5.0.0 (*)\n")
    r = gradle.extract(write_tmp("probe10.txt", tree))
    got = sorted((e["parent_name"], e["child_version"])
                 for e in r["edges"] if e["child_name"] == "shared:lib")
    print("edges:", got, "dupes_dropped:", r["tallies"]["duplicate_records_dropped"])


probe("P1 standard 5-part scoped line -> classifier qualifier", p1_classifier_standard_line)
probe("P2 source_location depth inflation on '|  |  ' lines", p2_depth_labels)
probe("P3 Gradle conflict + (*) combined marker", p3_gradle_conflict_star)
probe("P4 Gradle (n) unresolved marker disclosure", p4_gradle_n_marker)
probe("P5 Maven console-style multi-root capture", p5_maven_console_multiroot)
probe("P6 Maven appendOutput-style clean multi-root", p6_maven_appendoutput_multiroot)
probe("P7 Maven verbose omitted-for-conflict marker", p7_maven_verbose_conflict_marker)
probe("P8 scanner.purl authority spot checks", p8_purl_authority)
probe("P9 WebGoat REAL (optional) marker edge", p9_webgoat_optional_real)
probe("P10 Gradle (*) only (suite-covered sanity)", p10_gradle_star_only)
