"""R2.6 W4 instrument (validation-only): vulnerability-intelligence
PAYLOAD-CAPABILITY validation.

Verifies what the existing payload PRESERVES to support vulnerability
intelligence -- a capability check, NOT a claim that reachability is
accurate and NOT a new scoring policy. The RCMSP decision model is
untouched.

Capabilities checked (roadmap §10):
  1  direct vs transitive vulnerability classification
  2  dependency depth
  3  multiple introduction paths
  4  multiple parents
  5  multiple package versions
  6  ambiguous parent relationships
  7  reachability-related evidence fields
  8  vulnerability-to-package association
  9  evidence provenance
  10 confidence / uncertainty vocabulary + heuristic-candidate separation

Usage: python -I w4_payload_capability.py <clean_report.json> [<label>]
"""

import json
import sys
from collections import Counter
from pathlib import Path

d = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
label = sys.argv[2] if len(sys.argv) > 2 else Path(sys.argv[1]).parent.name
sb = d.get("sbom") or []
join = d.get("verified_edge_join") or {}
edges = (d.get("dependency_graph") or {}).get("edges") or []
hq = d.get("heuristic_dependency_candidates") or {}

def rows(pred):
    return [r for r in sb if pred(r)]

print(f"== W4 payload capability: {label} ==")
print(f"payload: {len(sb)} SBOM records, {len(edges)} graph edges")

# 1 direct vs transitive classification
dt = Counter(r.get("dependency_type") for r in sb)
vdt = Counter(r.get("dependency_type") for r in sb
              if r.get("vulnerabilities"))
flags = sum(1 for r in sb if r.get("is_direct") is not None
            or r.get("is_transitive") is not None)
print(f"[1] direct/transitive: {dict(dt)} | vuln-bearing: {dict(vdt)} | "
      f"is_direct/is_transitive flags on {flags}/{len(sb)}")

# 2 dependency depth
depths = Counter(str(r.get("dependency_depth")) for r in sb)
print(f"[2] dependency_depth populated: {len(sb) - depths.get('None', 0)}"
      f"/{len(sb)} distinct={sorted(depths)}")

# 3 multiple introduction paths
multi_intro = rows(lambda r: len(r.get("introduced_by") or []) > 1)
print(f"[3] introduced_by multi-path records: {len(multi_intro)} "
      f"(example keys: {sorted((multi_intro[0] or {}).keys())[:6] if multi_intro else '-'})")

# 4 multiple parents (edge level)
par = Counter()
for e in edges:
    if e.get("confidence") == "VERIFIED" and e.get("child_name"):
        par[(e.get("ecosystem"), e.get("child_name"), e.get("child_version"))] += 1
multi_par = {k: v for k, v in par.items() if v > 1}
print(f"[4] multi-parent identities: {len(multi_par)} "
      f"(join ambiguous_parents={join.get('ambiguous_parents')}, "
      f"ambiguous_parent_versions={join.get('ambiguous_parent_versions')})")

# 5 multiple package versions
nv = Counter((r.get("ecosystem"), r.get("name")) for r in sb)
multi_ver = {k: v for k, v in nv.items() if v > 1}
print(f"[5] same-name multi-version identities: {len(multi_ver)} "
      f"(examples: {list(multi_ver)[:3]})")

# 6 ambiguous parent relationships (edge disclosures)
amb_edges = [e for e in edges if e.get("confidence") == "AMBIGUOUS"]
print(f"[6] AMBIGUOUS edges: {len(amb_edges)} with candidate disclosure "
      f"{sum(1 for e in amb_edges if (e.get('ambiguity') or {}).get('candidates'))}"
      f"/{len(amb_edges)}")

# 7 reachability evidence fields
reach_fields = ["reachability_status", "reachability_method",
                "reachability_confidence", "reachability_evidence_type",
                "reachability_evidence", "reachability_priority"]
pop = {f: sum(1 for r in sb if r.get(f)) for f in reach_fields}
print(f"[7] reachability fields populated: {pop} "
      f"(capability only - NOT an accuracy claim)")

# 8 vulnerability-to-package association
vrec = rows(lambda r: r.get("vulnerabilities"))
vsum = sum(len(r.get("vulnerabilities") or []) for r in sb)
sample = vrec[0]["vulnerabilities"][0] if vrec else {}
print(f"[8] vuln-bearing packages: {len(vrec)}; total vuln associations: {vsum}; "
      f"vuln entry keys: {sorted(sample.keys())[:8] if sample else '-'}")

# 9 provenance
fp = sum(1 for r in sb if r.get("field_provenance"))
print(f"[9] field_provenance on {fp}/{len(sb)} records; "
      f"manifest_file on {sum(1 for r in sb if r.get('manifest_file'))}")

# 10 confidence / uncertainty + heuristic separation
confs = Counter(e.get("confidence") for e in edges)
print(f"[10] edge confidence vocabulary: {dict(confs)}; "
      f"heuristic candidates count={hq.get('count') if isinstance(hq, dict) else '?'} "
      f"excluded from canonical SBOM by disclosure")
if isinstance(hq, dict) and hq.get("count"):
    leak = [c for c in hq.get("candidates", [])
            if (c.get("name"), str(c.get("version"))) in
            {(r.get("name"), str(r.get("version"))) for r in sb}]
    print(f"    candidate leaks into canonical SBOM: {len(leak)}")

print("W4 capability matrix recorded (capability, not accuracy).")
