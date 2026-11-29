# R2_GRAPH_CONTRACT.md
## R2.0 — Common Graph Contract (proposal for approval) · 2026-11-12

**Status:** PROPOSAL — finalized during R2.1 implementation only after
approval of this document. Backed by the npm engine's proven shape
(`analysis/npm_lock_graph_v2.py`) so the npm path remains a strict subset.

## 1. Extraction result envelope (per lockfile)

Identical top-level keys to the npm engine's output (main.py's merge is
unchanged):

```jsonc
{
  "engine": "POETRY_LOCK_GRAPH_V1",        // or UV_…, PIPFILE_…, MAVEN_…, etc.
  "source": "<lockfile path>",
  "format_version": "<format info>",
  "graph_status": "VERIFIED_EDGES_AVAILABLE | NO_VERIFIED_EDGES | UNSUPPORTED_FORMAT | EXTRACTION_ERROR",
  "verified_edge_count": <int>,            // VERIFIED-confidence edges only
  "edges": [ <edge>… ],
  "tallies": {                              // disclosed, per §9 of the master prompt
    "expected": <int>, "extracted": <int>, "correct": <int>,   // filled by oracles, not extractors
    "invented": <int>, "missing": <int>,                       // oracle-side
    "ambiguous": <int>, "unresolved": <int>, "unsupported": <int>, "invalid": <int>,
    "duplicate_records_dropped": <int>
  },
  "evidence_policy": "AUTHORITATIVE_RELATIONSHIP_FIELDS_ONLY",
  "limitations": [ "…disclosed strings…" ]   // e.g. Pipenv membership-only
}
```

## 2. Edge schema (superset of the npm edge — all fields tolerant, None when absent)

| Field | Type | Notes |
|---|---|---|
| `ecosystem` | str | canonical (`pypi`, `npm`, `maven`, `go`, `cargo`, `gem`, `composer`, `nuget`) — matches `normalize_ecosystem()` |
| `parent_name` / `child_name` | str | raw identity per ecosystem (PyPI normalized name, Maven `group:artifact`, Go module path, npm name incl. scope) |
| `parent_version` / `child_version` | str | exact resolved version; `None` → never VERIFIED |
| `parent_purl` / `child_purl` | str | built via `scanner.purl` ONLY (single authority; None when unresolvable) |
| `source` | str | lockfile path |
| `source_location` | str | section/record reference (e.g. `[[package] name=X] [package.dependencies]`, `snapshots: name@ver`, TFM group) |
| `confidence` | enum | **VERIFIED / AMBIGUOUS / UNRESOLVED / UNSUPPORTED / INVALID** — join consumes VERIFIED only; AMBIGUOUS disclosed, never stamped |
| `evidence_source` | str | e.g. `POETRY_PACKAGE_DEPENDENCIES`, `PNPM_SNAPSHOT_DEPENDENCIES`, `NUGET_TARGET_DEPENDENCIES`, `GOMOD_REQUIRE` |
| `fingerprint` | str | sha256 over a canonical `(ecosystem, parent_name, parent_version, child_name, child_version)` tuple — STABLE across runs (npm's `parent|child` shape preserved via adapter) |
| `scope` | str | `runtime | dev | optional | peer | build | test | unknown` (markers/groups mapped honestly) |
| `kind` | str | ecosystem-specific classification (npm's `dependency_kind` generalizes) |
| `qualifiers` | dict | platform/TFM/env markers (NuGet TFM, Poetry python_version markers, Cargo target) |
| `resolution_status` | str | per-child resolution note (extends npm's) |
| `ambiguity` | dict | present on AMBIGUOUS edges: candidate child instances the constraint matched; never resolved arbitrarily |
| `dependency_kind` / `requested_spec` / `parent_lockfile_path` / `child_lockfile_path` | npm compat | populated by the npm adapter so existing consumers keep working |

## 3. Confidence semantics (binding)

| Confidence | Meaning | May become a parent stamp? |
|---|---|---|
| VERIFIED | authoritative declaration + unique resolution to an exact child identity | yes (join stamps parent/provenance) |
| AMBIGUOUS | authoritative declaration, multiple candidate child instances | **no** — disclosed with candidate list (`verified_parent_instances` semantics preserved) |
| UNRESOLVED | child identity not present/resolvable in the lockfile universe | no — counted |
| UNSUPPORTED | format cannot express the relationship (e.g. Pipfile.lock) | no — disclosed limitation |
| INVALID | malformed record | no — counted, never guessed |

**No ambiguity-to-verified conversion, anywhere.** Multiple parents and
multiple versions flow into the existing F-1/F-2 populations unchanged.

## 4. Join integration contract (additive; no fork)

- `_is_npm_ecosystem()` gate → edge `ecosystem` field drives matching;
  per-ecosystem name normalization inside the existing purl-equivalent
  matcher: PyPI PEP 503 (`[-_.]+ → -`, casefold), Maven (`group:artifact`
  split, both parts), Go (module path casefold), npm/others unchanged
  (case-insensitive name + exact version).
- `verified_edge_join` summary gains per-ecosystem tallies (additive keys,
  e.g. `by_ecosystem: {"pypi": {...}}`) — existing keys unchanged.
- `stamp_parent_provenance` (R1 W2) unchanged — it reads join stamps only.
- `verified_root_declared` remains npm-only (other formats have no root node
  concept; no synthetic root is minted for non-npm ecosystems).

## 5. Consumer compatibility

- CycloneDX: endpoints are purls (`pkg:pypi/flask@3.0.3` …) — resolved by the
  existing index (W1); npm workspace/file prefixes stay npm-specific; new
  ecosystems emit no synthetic root.
- Reports/summaries: counts flow through the existing gate — no new summary
  semantics.
- Disclosure: `payload["dependency_graph"]["sources"]` + per-file
  `graph_status` + `limitations` lists; nothing silently dropped.

## 6. Contract validation (R2.0 acceptance)

The contract is validated in R2.1 by: (a) npm adapter round-trip — the
NodeGoat suite + oracle must remain byte-stable through the adapter layer;
(b) Poetry/uv golden fixtures asserting every schema field; (c) the standing
cross-format checker. No production data flows through the contract until
those pass.
