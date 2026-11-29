"""B-7 (D-005) Gemfile.lock GIT/PATH/PLUGIN classification fixtures + probe.

Six isolated fixtures per tasks.md section 10 step 3, run through the
MEMBERSHIP parser (scanner/manifests/gemfile_lock.py -- the B-7 target) and,
for design reference, the R2.5 graph extractor (analysis/lock_graph/rubygems.py,
which already models section provenance).  No repo files are modified; all
fixtures live in this evidence directory.
"""
import json
import sys
from pathlib import Path

REPO = Path(r"D:\Data\Code test\R-SecOpsX_P0_AUDIT")
sys.path.insert(0, str(REPO))

from scanner.manifests.gemfile_lock import parse_gemfile_lock  # noqa: E402
from analysis.lock_graph import rubygems as rg  # noqa: E402

HERE = Path(__file__).resolve().parent

FIXTURES = {
    # 1. GIT dependency with sufficient provenance (remote + revision + branch)
    "case1_git_sufficient_provenance": """\
GIT
  remote: https://github.com/example/rails-fork.git
  revision: abc123def4567890abc123def4567890abc123de
  branch: main
  specs:
    rails-forked (7.0.0 abc123de)
      actionpack (= 7.0.0)

GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.0.0)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  rails-forked!

BUNDLED WITH
   2.4.10
""",
    # 2. GIT dependency with missing/ambiguous provenance (no revision/remote)
    "case2_git_missing_provenance": """\
GIT
  specs:
    mystery-gem (2.1.3)

DEPENDENCIES
  mystery-gem
""",
    # 3. PATH dependency with local path evidence
    "case3_path_local_evidence": """\
PATH
  remote: vendor/gems/local_thing
  specs:
    local_thing (1.4.2)
      other_dep (>= 1.0)

GEM
  remote: https://rubygems.org/
  specs:
    other_dep (1.0.0)

DEPENDENCIES
  local_thing
""",
    # 4. PATH dependency with missing target / insufficient evidence
    "case4_path_missing_target": """\
PATH
  specs:
    orphan_path_gem (0.9.0)

DEPENDENCIES
  orphan_path_gem
""",
    # 5. PLUGIN dependency with explicit plugin metadata
    "case5_plugin_explicit_metadata": """\
PLUGIN
  remote: https://plugin-source.example.com/
  specs:
    bundler-plugin-gem (3.2.1)

SOURCE
  remote: https://rubygems.org/

GEM
  specs:
    unrelated (5.0.0)

DEPENDENCIES
  bundler-plugin-gem
""",
    # 6. Plugin-like metadata that must NOT be misclassified
    "case6_not_plugin_despite_name": """\
GEM
  remote: https://rubygems.org/
  specs:
    my-plugin-tools (1.0.0)
    plugins-manager (2.0.0)

PATH
  remote: vendor/gems
  specs:
    plugin_loader_sim (0.3.0)

DEPENDENCIES
  my-plugin-tools
  plugins-manager
""",
}

out = {}
for name, text in FIXTURES.items():
    fx = HERE / f"fixture_{name}__Gemfile.lock"
    fx.write_text(text, encoding="utf-8")
    rows = parse_gemfile_lock(str(fx))
    # graph extractor (R2.5) — design reference for section provenance
    graph = rg.extract(str(fx))
    kinds = sorted({((e.get("qualifiers") or {}).get("source_kind") or "")
                    for e in graph.get("edges") or []})
    out[name] = {
        "membership_rows": [{"name": r["name"], "version": r["version"],
                             "direct": r["direct"]} for r in rows],
        "membership_collected": len(rows),
        "graph_edge_source_kinds": kinds,
        "graph_status": graph.get("graph_status"),
    }

(HERE / "b7_probe_result.json").write_text(
    json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1))
