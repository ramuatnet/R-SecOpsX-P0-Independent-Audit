"""B3-ID Phase B -- implementation tests (Wave 1 portion).

Contract: audit_output/B3_ID_PHASE_B_IMPLEMENTATION_CONTRACT.md (sha256
8feae873...) under the signed coding authorization (Waves 1-3; Wave 4
remains unauthorized). Wave 1 covers the machine-readable identity
surfaces: G1 (stable UIDs), G3 (SARIF compatibility), G8 (cross-engine),
the B8 uid extension (AUD-S03: format / SARIF agreement / R-7 duplicates)
and the webhook projection assertions. The disclosed test-impact
inventory items live in the updated legacy test files:
test_finding_identity.py::test_t10 (pin flip), test_sarif_codeflows.py
(additive uid assertions), test_phase5_webhook_export.py (projection
subset pin extended).

Wave 2 (R6-T1..T6 / R7-T1..T5 / N1-N7 + N2b/N2c/N7b / G2/G4/G5/G7/G9/
G10/G12/G13) and Wave 3 surfaces land in later passes of this file.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import finding_identity as fi  # noqa: E402
from reporting.sarif_export import SARIF_UID_KEY, build_sarif  # noqa: E402
from reporting.webhook_export import (  # noqa: E402
    WEBHOOK_SCHEMA,
    build_findings_webhook_payload,
)
from tools import report_audit  # noqa: E402

ROOT = r"D:\Data\Code test\target_app"   # lexical pin root (no FS access)
UID_RE = fi.UID_RE


def _row(i, snip="sink(x)", ln=10):
    return {"engine": "scanner.sast", "rule_id": f"RULE_{i}",
            "file": ROOT + f"\\src\\m{i}.py", "line": ln, "snippet": snip}


def _uid_finding(uid, **over):
    f = {"engine": "scanner.sast", "rule_id": "SSRF_HTTP", "vuln_type": "ssrf",
         "file": "s.py", "line": 5, "snippet": "requests.get(u)",
         "severity": "High", "title": "SSRF"}
    f.update(over)
    if uid is not None:
        f["finding_uid"] = uid
    return f


def _uid(hex32):
    return "b3id1-" + hex32


# ------------------------------------------------------------------ G1 -----
def test_g1_uid_multiset_identical_across_repeats():
    rows = [_row(i) for i in range(4)]
    a = [dict(r) for r in rows]
    b = [dict(r) for r in reversed(rows)]
    fi.assign_uids(a, ROOT)
    fi.assign_uids(b, ROOT)
    assert sorted(f["finding_uid"] for f in a) == \
        sorted(f["finding_uid"] for f in b)


def test_g1_perturbation_changes_only_the_edited_finding():
    rows = [_row(i) for i in range(3)]
    before = [dict(r) for r in rows]
    fi.assign_uids(before, ROOT)
    edited = [dict(r) for r in rows]
    edited[1]["snippet"] = "system(cmd)"     # code edit -> digest changes
    fi.assign_uids(edited, ROOT)
    changed = [i for i in range(3)
               if before[i]["finding_uid"] != edited[i]["finding_uid"]]
    assert changed == [1], "uid delta must map exactly to the source edit"


# ------------------------------------------------------------------ G3 -----
def test_g3_uid_key_present_and_equals_json_uid():
    fs = [_uid_finding(_uid("a" * 32))]
    sarif = build_sarif({"findings": fs})
    res = sarif["runs"][0]["results"][0]
    assert res["partialFingerprints"][SARIF_UID_KEY] == fs[0]["finding_uid"]
    assert res["partialFingerprints"]["primaryLocationLineHash"] == \
        "s.py:5:SSRF_HTTP"


def test_g3_missing_uid_key_absent_never_fabricated():
    sarif = build_sarif({"findings": [_uid_finding(None)]})
    res = sarif["runs"][0]["results"][0]
    assert SARIF_UID_KEY not in res["partialFingerprints"]
    assert "b3id1-" not in repr(sarif)


def test_g3_malformed_uid_flagged_by_b8_not_repaired():
    payload = {"findings": [
        _uid_finding("b3id1-XYZ", rule_id="R", file="a.py", line=1)]}
    problems = report_audit._check_sast_uid(Path("unused"), payload)
    assert any("malformed finding_uid" in p for p in problems)
    # the export surface passes the value through verbatim (never repaired)
    sarif = build_sarif(payload)
    assert sarif["runs"][0]["results"][0]["partialFingerprints"][
        SARIF_UID_KEY] == "b3id1-XYZ"


def test_g3_sarif_agreement_mismatch_flagged(tmp_path):
    uid = _uid("b" * 32)
    (tmp_path / "Security_Report.sarif").write_text(json.dumps(
        {"version": "2.1.0", "runs": [{"results": [
            {"partialFingerprints": {SARIF_UID_KEY: _uid("c" * 32)}}]}]}),
        encoding="utf-8")
    payload = {"findings": [_uid_finding(uid)]}
    problems = report_audit._check_sast_uid(tmp_path, payload)
    assert any("missing from" in p for p in problems)
    assert any("matches no payload finding" in p for p in problems)


def test_g3_sarif_agreement_ok_when_keys_match(tmp_path):
    uid = _uid("1" * 32)
    (tmp_path / "Security_Report.sarif").write_text(json.dumps(
        {"version": "2.1.0", "runs": [{"results": [
            {"partialFingerprints": {"primaryLocationLineHash": "a.py:1:R1",
                                     SARIF_UID_KEY: uid}}]}]}),
        encoding="utf-8")
    payload = {"findings": [_uid_finding(uid, rule_id="R1", file="a.py", line=1)]}
    assert report_audit._check_sast_uid(tmp_path, payload) == []


def test_g3_legacy_key_byte_identical_with_uid_present():
    res = build_sarif({"findings": [_uid_finding(_uid("d" * 32))]})[
        "runs"][0]["results"][0]
    legacy = {k: v for k, v in res["partialFingerprints"].items()
              if k != SARIF_UID_KEY}
    assert legacy == {"primaryLocationLineHash": "s.py:5:SSRF_HTTP"}


# ------------------------------------------------------------------ G8 -----
def test_g8_cross_engine_distinct_uids_agree_in_sarif_and_json():
    a = _uid_finding(None, engine="scanner.sast", rule_id="INJ",
                     file="y.py", line=9, snippet="handler(req)")
    b = _uid_finding(None, engine="scanner.taint_engine", rule_id="INJ",
                     file="y.py", line=9, snippet="handler(req)")
    fi.assign_uids([a, b], ROOT)
    assert a["finding_uid"] != b["finding_uid"]
    sarif = build_sarif({"findings": [a, b]})
    keys = [r["partialFingerprints"][SARIF_UID_KEY]
            for r in sarif["runs"][0]["results"]]
    assert keys == [a["finding_uid"], b["finding_uid"]]


def test_g8_missing_engine_uses_unknown_token():
    f = _uid_finding(None, engine=None, rule_id="INJ",
                     file="y.py", line=9, snippet="handler(req)")
    g = dict(f, engine="unknown")
    fi.assign_uids([f], ROOT)
    fi.assign_uids([g], ROOT)
    assert f["finding_uid"] == g["finding_uid"]
    assert UID_RE.match(f["finding_uid"])


# ------------------------------------------------------- B8 / AUD-S03 ------
def test_b8_duplicate_uid_flagged_r7(tmp_path):
    uid = _uid("e" * 32)
    payload = {"findings": [
        _uid_finding(uid, rule_id="R1", file="a.py", line=1),
        _uid_finding(uid, rule_id="R2", file="b.py", line=2)]}
    problems = report_audit._check_sast_uid(tmp_path, payload)
    assert any("duplicate finding_uid" in p and "R-7" in p for p in problems)
    # both findings preserved: the audit never mutates the payload
    assert len(payload["findings"]) == 2


def test_b8_clean_on_uid_bearing_and_legacy_rows(tmp_path):
    payload = {"findings": [
        _uid_finding(_uid("f" * 32), rule_id="R1", file="a.py", line=1),
        _uid_finding(None, rule_id="R2", file="b.py", line=2)]}  # legacy row
    assert report_audit._check_sast_uid(tmp_path, payload) == []


def _audit_payload(findings):
    return {
        "findings": findings,
        "metadata": {"raw_candidates": len(findings)},
        "filter_trace": [],
        "aggregates": {
            "consistency": {"ok": True, "failing": []},
            "counts": {"total_reported": len(findings),
                       "sast_records": len(findings),
                       "sca_vulnerable_packages": 0,
                       "grouped_records": len(findings)},
        },
    }


def _make_out_dir(tmp_path: Path, payload: dict) -> Path:
    out = tmp_path / "scan_out"
    out.mkdir(parents=True, exist_ok=True)
    (out / "clean_report.json").write_text(json.dumps(payload), encoding="utf-8")
    for name in ("Security_Report.pdf", "Security_Report.xlsx"):
        (out / name).write_bytes(b"PADDING" * 256)
    return out


def test_b8_full_gate_rejects_duplicate_uid(tmp_path):
    uid = _uid("2" * 32)
    findings = [
        {"rule_id": "R1", "severity": "high", "file": "a.py", "line": 1,
         "finding_uid": uid},
        {"rule_id": "R2", "severity": "low", "file": "b.py", "line": 2,
         "finding_uid": uid},
    ]
    out = _make_out_dir(tmp_path, _audit_payload(findings))
    assert report_audit.main([str(out)]) == 1


def test_b8_full_gate_accepts_clean_uids(tmp_path):
    findings = [
        {"rule_id": "R1", "severity": "high", "file": "a.py", "line": 1,
         "finding_uid": _uid("3" * 32)},
        {"rule_id": "R2", "severity": "low", "file": "b.py", "line": 2},
    ]
    out = _make_out_dir(tmp_path, _audit_payload(findings))
    assert report_audit.main([str(out)]) == 0


def test_b8_clean_on_standing_artifacts():
    # Artifact-scoped (gitignored data/outputs): runs where the standing
    # artifacts exist, skips in a fresh clone. The standing sweep is an
    # acceptance condition on this host's artifacts, not a portable fixture.
    root = Path(__file__).resolve().parents[1] / "data" / "outputs"
    reports = sorted(root.glob("*/clean_report.json")) if root.is_dir() else []
    if not reports:
        pytest.skip("standing data/outputs artifacts absent (artifact-scoped)")
    for rep in reports:
        payload = json.loads(rep.read_text(encoding="utf-8"))
        assert report_audit._check_sast_uid(rep.parent, payload) == [], rep


# ------------------------------------------------------ webhook projection --
def test_webhook_projection_carries_finding_uid_additively():
    f = {"finding_id": "2fd1b5a2-30ec-57ce-bbea-0af449c67a55",
         "finding_uid": _uid("4" * 32),
         "rule_id": "R", "vuln_type": "x", "severity": "High",
         "cwe": "CWE-1", "file": "a.py", "line": 1,
         "description": "d", "remediation": "r", "confidence": "high"}
    webhook = build_findings_webhook_payload({"findings": [f]})
    projected = webhook["findings"][0]
    assert projected["finding_uid"] == f["finding_uid"]   # additive uid
    assert projected["finding_id"] == f["finding_id"]     # uuid5 unchanged
    assert projected["rule_id"] == "R"                    # legacy unchanged
    assert WEBHOOK_SCHEMA == "rsecopsx.findings-webhook/v2"


def test_webhook_projection_omits_absent_uid():
    f = {"finding_id": "2fd1b5a2-30ec-57ce-bbea-0af449c67a55",
         "rule_id": "R", "vuln_type": "x", "severity": "High",
         "cwe": "CWE-1", "file": "a.py", "line": 1,
         "description": "d", "remediation": "r", "confidence": "high"}
    webhook = build_findings_webhook_payload({"findings": [f]})
    assert "finding_uid" not in webhook["findings"][0]
    assert webhook["findings"][0]["finding_id"] == f["finding_id"]


# ===========================================================================
# Phase B Wave 2 -- preference and propagation chains (contract §10 Wave 2).
# R-6 (§4), R-7 (§5), gates G2/G4/G5/G7/G9/G10/G12/G13, N1–N7 + N2b/N2c/N7b.
# Fixtures follow R-B11: consumer tests use post-normalize-shaped findings
# carrying BOTH identity domains (uuid5 finding_id + b3id1- finding_uid).
# ===========================================================================
import hashlib  # noqa: E402

from core.analyzer import deduplicate, group_by_severity  # noqa: E402
from core.deduplicator import root_key  # noqa: E402
from core.evidence_adapter import normalize_finding_evidence  # noqa: E402
from core.evidence_schema import Evidence  # noqa: E402
from core.finding_model import normalize_finding, normalize_payload  # noqa: E402
from core import attack_graph  # noqa: E402
from reporting import attack_path_view as _apv  # noqa: E402
from reporting import triage_spa as _spa  # noqa: E402
from accuracy.layer import apply_accuracy_layer  # noqa: E402
from scanner import change_intelligence as _ci  # noqa: E402
from scanner import changed_line_security as _cls  # noqa: E402
from scanner import fix_patch_intelligence as _fpi  # noqa: E402
from scanner import pr_review_integration as _pri  # noqa: E402
from scanner import security_test_generator as _stg  # noqa: E402

UUID5 = "2fd1b5a2-30ec-57ce-bbea-0af449c67a55"   # well-formed uuid5-shaped stand-in


def _payload_finding(uid=None, **over):
    """R-B11 realism: post-normalize-shaped finding carrying BOTH ids."""
    f = {"engine": "scanner.sast", "rule_id": "SSRF_HTTP", "vuln_type": "ssrf",
         "file": "s.py", "line": 5, "snippet": "requests.get(u)",
         "severity": "High", "title": "SSRF", "finding_id": UUID5}
    if uid is not None:
        f["finding_uid"] = uid
    f.update(over)
    return f


# ------------------------------------------------------------------ G2 -----
def test_g2_triage_spa_python_chain():
    u = _uid("11" * 16)
    assert _spa._row(_payload_finding(u))["id"] == u            # uid preferred
    assert _spa._row(_payload_finding())["id"] == UUID5         # exact fallback: uuid5
    assert _spa._row(_payload_finding(
        None, finding_id=None, fingerprint="fp-1"))["id"] == "fp-1"
    assert _spa._row(_payload_finding(None, finding_id=None))[
        "id"] == "SSRF_HTTP:s.py:5"                             # composite retained


def test_g2_triage_spa_js_mirror_chain_order():
    # The JS mirror is emitted as a static string; pin the chain ORDER
    # (Python/JS parity per contract §6.1 #2): uid || finding_id || fingerprint.
    src = Path(_spa.__file__).read_text(encoding="utf-8")
    assert "f.finding_uid || f.finding_id || f.fingerprint" in src


def test_g2_changed_line_security_chain():
    u = _uid("12" * 16)
    ci = {"files": [{"path": "s.py", "added_lines": [5]}]}
    row = _cls.enrich_changed_line_findings(
        {"findings": [_payload_finding(u)], "change_intelligence": ci}
    )["changed_line_security"]["findings"][0]
    assert row["finding_id"] == u                               # uid preferred
    row2 = _cls.enrich_changed_line_findings(
        {"findings": [_payload_finding()], "change_intelligence": ci}
    )["changed_line_security"]["findings"][0]
    assert row2["finding_id"] == UUID5                          # exact fallback
    row3 = _cls.enrich_changed_line_findings(
        {"findings": [_payload_finding(None, finding_id=None)],
         "change_intelligence": ci}
    )["changed_line_security"]["findings"][0]
    assert row3["finding_id"] is None                           # legacy "" -> None


def test_g2_security_test_generator_chain():
    u = _uid("13" * 16)
    out = _stg.generate_security_test_blueprints({"findings": [_payload_finding(u)]})
    rows = out["security_test_generation"]["blueprints"]
    assert rows[0]["finding_id"] == u                           # uid preferred
    assert rows[0]["test_id"] == "SEC-TEST-" + u                # derived verbatim
    out2 = _stg.generate_security_test_blueprints({"findings": [_payload_finding()]})
    rows2 = out2["security_test_generation"]["blueprints"]
    assert rows2[0]["finding_id"] == UUID5                      # exact fallback


def test_g2_fix_patch_intelligence_chain():
    u = _uid("14" * 16)
    assert _fpi._deterministic_finding_id(_payload_finding(u)) == u
    assert _fpi._deterministic_finding_id(_payload_finding()) == UUID5
    # content-derived fallback retained for legacy inputs (no ids at all)
    bare = {"rule_id": "R9", "file": "b.py", "line": 3, "message": "m"}
    d1 = _fpi._deterministic_finding_id(bare)
    assert d1 and "b3id1-" not in d1                            # N5: never fabricated
    assert d1 == _fpi._deterministic_finding_id(dict(bare))     # deterministic


def test_g2_attack_graph_chain():
    u = _uid("15" * 16)
    paths = attack_graph.get_attack_paths([_payload_finding(u, source="src", sink="snk")])
    assert paths and paths[0]["finding_id"] == u                # uid preferred
    paths2 = attack_graph.get_attack_paths([_payload_finding(None, source="src", sink="snk")])
    assert paths2[0]["finding_id"] == UUID5                     # exact fallback
    paths3 = attack_graph.get_attack_paths([_payload_finding(None, finding_id=None, source="src", sink="snk")])
    assert paths3[0]["finding_id"] == ""                        # legacy "" retained


def test_g2_attack_path_view_chain():
    u = _uid("16" * 16)
    assert _apv.attack_path_view(
        {"finding_uid": u, "finding_id": UUID5, "id": "x"})["finding_id"] == u
    assert _apv.attack_path_view({"finding_id": UUID5, "id": "x"})["finding_id"] == UUID5
    assert _apv.attack_path_view({"id": "x"})["finding_id"] == "x"
    assert _apv.attack_path_view({})["finding_id"] == ""


def test_g2_change_intelligence_c3_five_cases():
    _fid = _ci._finding_id
    u = _uid("17" * 16)
    assert _fid({"finding_uid": u}, 0) == u                     # (1) uid wins
    assert _fid({"finding_id": UUID5}, 0) == UUID5              # (2) uuid5 fallback
    assert _fid({"id": "row-id"}, 0) == "row-id"                # (3) id fallback
    assert _fid({"rule_id": "R1"}, 0) == "R1"                   # (3b) rule_id
    assert _fid({"key": "k"}, 0) == "k"                         # (3c) key
    assert _fid({}, 6) == "UNIDENTIFIED_FINDING_000007"         # (4) positional byte-verbatim
    assert _fid({"id": "a"}, 0) != _fid({"id": "b"}, 0)         # (5) no collapse
    assert _fid({"finding_uid": u, "finding_id": UUID5}, 0) == u      # uid > uuid5
    assert _fid({"finding_id": UUID5, "id": "row-id"}, 0) == UUID5    # §3.3 order (C-3)


def test_g2_accuracy_layer_chain_and_duplicate_semantics():
    u1, u2 = _uid("18" * 16), _uid("19" * 16)
    f1 = _payload_finding(u1)
    f2 = _payload_finding(u2)                    # same file+line+rule as f1
    payload = apply_accuracy_layer({"findings": [f1, f2]})
    audit = payload["accuracy"]["audit"]
    assert audit[0]["finding_id"] == u1
    assert audit[1]["finding_id"] == u2
    assert audit[1]["verdict"] == "DUPLICATE"    # DUPLICATE semantics unchanged
    payload2 = apply_accuracy_layer({"findings": [_payload_finding()]})
    assert payload2["accuracy"]["audit"][0]["finding_id"] == UUID5  # exact fallback


def test_g2_pr_review_integration_chain():
    u = _uid("1a" * 16)
    payload = _pri.enrich_pr_review_integration(
        {"changed_line_security": {"findings": [
            {"on_changed_line": True, "finding_uid": u, "finding_id": UUID5,
             "path": "a.py", "changed_lines": [1]}]}})
    rows = payload["pr_review_integration"]["review_comments"]
    assert rows[0]["finding_id"] == u
    assert rows[0]["comment_id"] == "PR-COMMENT-" + u
    payload2 = _pri.enrich_pr_review_integration(
        {"changed_line_security": {"findings": [
            {"on_changed_line": True, "finding_id": UUID5,
             "path": "a.py", "changed_lines": [1]}]}})
    assert payload2["pr_review_integration"]["review_comments"][0][
        "finding_id"] == UUID5                  # exact fallback
    payload3 = _pri.enrich_pr_review_integration(
        {"changed_line_security": {"findings": [
            {"on_changed_line": True, "path": "a.py", "changed_lines": [1]}]}})
    assert payload3["pr_review_integration"]["review_comments"][0][
        "finding_id"] == "UNIDENTIFIED_FINDING"  # legacy sentinel retained


# ------------------------------------------------- R-6 (§4.6 R6-T1..T6) ----
def test_r6_t1_uid_preferred_relationship():
    u = _uid("1b" * 16)
    ev = normalize_finding_evidence(_payload_finding(u))
    assert ev.related_finding_id == u           # singular field, one value


def test_r6_t2_uid_less_relationship_preserved():
    f = _payload_finding(None)
    ev = normalize_finding_evidence(f)
    assert ev.related_finding_id == f["finding_id"]             # unchanged chain tail
    assert ev.related_finding_id == normalize_finding_evidence(
        dict(f)).related_finding_id                             # deterministic
    assert "b3id1-" not in str(ev.related_finding_id)           # no fabrication (N5)


def test_r6_t3_mixed_version_records_coexist():
    u = _uid("1c" * 16)
    hist = normalize_finding_evidence(_payload_finding(None))   # historical class
    new = normalize_finding_evidence(_payload_finding(u))       # new uid-bearing class
    recs = [hist.to_dict(), new.to_dict()]
    assert recs[0]["related_finding_id"] == UUID5
    assert recs[1]["related_finding_id"] == u
    # a HISTORICAL uuid5 relationship record referencing a current finding
    # that carries BOTH ids: value correspondence preserved, no schema failure
    dual = _payload_finding(u)                                  # carries both ids
    assert dual["finding_id"] == UUID5 and dual["finding_uid"] == u
    assert recs[0]["related_finding_id"] == dual["finding_id"]
    assert recs[1]["related_finding_id"] == dual["finding_uid"]


def test_r6_t4_missing_uid_fallback_deterministic():
    f = _payload_finding(None)
    r1 = normalize_finding_evidence(dict(f)).related_finding_id
    r2 = normalize_finding_evidence(dict(f)).related_finding_id
    assert r1 == r2 == f["finding_id"]          # deterministic, no fabrication


def test_r6_t5_group_key_relationship_values_pass_through():
    ev = Evidence.create(
        source=normalize_finding_evidence(_payload_finding()).source,
        provenance=normalize_finding_evidence(_payload_finding()).provenance,
        evidence_type=normalize_finding_evidence(_payload_finding()).type,
        content_or_context="x",
        confidence=normalize_finding_evidence(_payload_finding()).confidence,
        related_finding_id="SSRF|s.py|5",       # bundler-class group_key value
    )
    assert ev.to_dict()["related_finding_id"] == "SSRF|s.py|5"  # untouched


def test_r6_t6_dual_id_finding_singular_relationship_field():
    u = _uid("1d" * 16)
    f = _payload_finding(u)                     # finding retains BOTH ids
    assert f["finding_uid"] == u and f["finding_id"] == UUID5
    ev = normalize_finding_evidence(f)
    assert ev.related_finding_id == u           # field is SINGULAR: uid wins
    assert UUID5 not in str(ev.related_finding_id) or \
        ev.related_finding_id == u              # never both simultaneously


# ------------------------------------------------- R-7 (§5.3 R7-T1..T5) ----
def test_r7_t1_duplicate_uid_detected_both_preserved(tmp_path):
    u = _uid("1e" * 16)
    payload = {"findings": [
        _payload_finding(u, rule_id="R1", file="a.py", line=1),
        _payload_finding(u, rule_id="R1", file="a.py", line=2)]}
    problems = report_audit._check_sast_uid(tmp_path, payload)
    assert any("duplicate finding_uid" in p and "R-7" in p for p in problems)
    assert len(payload["findings"]) == 2        # both preserved for diagnosis


def test_r7_t2_duplicate_across_files_detected(tmp_path):
    u = _uid("1f" * 16)
    payload = {"findings": [
        _payload_finding(u, rule_id="R1", file="a.py", line=1),
        _payload_finding(u, rule_id="R1", file="b.py", line=1)]}
    assert any("duplicate finding_uid" in p
               for p in report_audit._check_sast_uid(tmp_path, payload))


def test_r7_t3_duplicate_across_rules_detected(tmp_path):
    u = _uid("20" * 16)
    payload = {"findings": [
        _payload_finding(u, rule_id="R1", file="a.py", line=1),
        _payload_finding(u, rule_id="R2", file="a.py", line=1)]}
    assert any("duplicate finding_uid" in p
               for p in report_audit._check_sast_uid(tmp_path, payload))


def test_r7_t4_repeated_scan_stability_not_flagged(tmp_path):
    u = _uid("21" * 16)
    run_a = {"findings": [_payload_finding(u)]}
    run_b = {"findings": [_payload_finding(u)]}   # same finding re-scanned
    assert report_audit._check_sast_uid(tmp_path, run_a) == []
    assert report_audit._check_sast_uid(tmp_path, run_b) == []


def test_r7_t5_occurrences_of_one_finding_not_flagged(tmp_path):
    u = _uid("22" * 16)
    payload = {"findings": [dict(_payload_finding(u), occurrences=[
        {"file": "s.py", "line": 5, "snippet": "requests.get(u)"},
        {"file": "s.py", "line": 7, "snippet": "requests.get(v)"},
    ])]}
    assert report_audit._check_sast_uid(tmp_path, payload) == []


# ------------------------------------------- G13 normalization N-tests -----
def test_g13_n1_pre_uid_site_uuid5_and_incoming_uid_survival():
    # Real :3870 expression (pre-UID stage): per-finding normalize of raw
    # findings. A generated uid is NOT required here; any INCOMING uid must
    # survive and uuid5 must be stamped. No fabrication.
    raw = _payload_finding(None)                # no uid yet (pipeline order)
    out = normalize_payload({"findings": [dict(raw)]})["findings"][0]
    assert out["finding_id"]                    # uuid5 stamped
    assert len(out["finding_id"]) == 36
    assert "finding_uid" not in out or out["finding_uid"] is None
    pre = _payload_finding(_uid("23" * 16))     # INCOMING uid (e.g. replayed row)
    out2 = normalize_payload({"findings": [dict(pre)]})["findings"][0]
    assert out2["finding_uid"] == pre["finding_uid"]            # byte-identical
    assert out2["finding_id"] == pre["finding_id"]


def test_g13_n2_post_uid_site_uid_preserved():
    f = _payload_finding(None)
    fi.assign_uids([f], ROOT)
    u = f["finding_uid"]
    out = normalize_payload({"findings": [dict(f)]})["findings"][0]  # :3956 fn
    assert out["finding_uid"] == u              # byte-identical
    assert out["finding_id"] == f["finding_id"]


def test_g13_n2b_iac_metadata_site_uid_preserved():
    from main import _apply_iac_metadata        # real main.py flow (:3976)
    f = _payload_finding(None)
    fi.assign_uids([f], ROOT)
    u = f["finding_uid"]
    payload = {"findings": [dict(f)], "metadata": {}}
    _apply_iac_metadata(payload)                # real stage
    out = normalize_payload(payload)["findings"][0]   # the :3976 expression
    assert out["finding_uid"] == u


def test_g13_n2c_final_integrity_pass_uid_preserved():
    from main import _final_report_integrity_pass   # real main.py flow (:1694-1695)
    f = _payload_finding(None)
    fi.assign_uids([f], ROOT)
    u = f["finding_uid"]
    # the integrity pass rebuilds findings from occurrences; a finding whose
    # occurrences do not survive is dropped, so the fixture carries one
    f_occ = dict(f, occurrences=[{"file": "s.py", "line": 5,
                                  "snippet": "requests.get(u)"}])
    payload = _final_report_integrity_pass(
        {"findings": [f_occ], "metadata": {}})
    assert payload["findings"], "fixture finding must survive the integrity pass"
    assert payload["findings"][0]["finding_uid"] == u


def test_g13_n3_uuid5_not_overwritten():
    f = _payload_finding(_uid("24" * 16))
    out = normalize_finding(dict(f))
    assert out["finding_id"] == UUID5           # uuid5 value unchanged
    assert out["finding_id"].count("-") == 4    # uuid5 format asserted
    assert "b3id1-" not in out["finding_id"]    # no b3id token in the field


def test_g13_n4_normalization_deterministic():
    f = _payload_finding(_uid("25" * 16))
    a = normalize_payload({"findings": [dict(f)]})["findings"][0]
    b = normalize_payload({"findings": [dict(f)]})["findings"][0]
    assert a == b


def test_g13_n5_consumers_never_generate_uids():
    # every Wave-2 consumer fed a uid-less finding emits no b3id1- value
    legacy = _payload_finding(None, finding_id=None)
    assert "b3id1-" not in repr(_spa._row(legacy))
    assert "b3id1-" not in repr(_ci._finding_id(legacy, 0))
    assert "b3id1-" not in repr(_fpi._deterministic_finding_id(legacy))
    assert "b3id1-" not in repr(attack_graph.get_attack_paths(
        [dict(legacy, source="a", sink="b")]))
    ev = normalize_finding_evidence(dict(legacy))
    assert ev.related_finding_id is None or "b3id1-" not in str(ev.related_finding_id)
    sarif = build_sarif({"findings": [_uid_finding(None)]})
    assert "b3id1-" not in repr(sarif)


def test_g13_n6_conflict_policy_uid_wins_nothing_deleted():
    u = _uid("26" * 16)
    f = _payload_finding(u)                     # uid vs uuid5 conflict by design
    ev = normalize_finding_evidence(f)
    assert ev.related_finding_id == u           # uid wins the chain
    assert f["finding_id"] == UUID5             # uuid5 retained on the finding
    assert f["finding_uid"] == u                # nothing deleted


def test_g13_n7_constrained_line_shift():
    # Identity tuple (engine/rule/canonical_path/digest) + ordinal stable:
    # uid UNCHANGED across the shift while uuid5 (line-anchored) CHANGES.
    f = {"engine": "scanner.sast", "rule_id": "SSRF_HTTP", "file": ROOT + "\\src\\x.py",
         "line": 10, "snippet": "requests.get(u)"}
    a = dict(f)
    fi.assign_uids([a], ROOT)
    b = dict(f, line=11)                        # blank line inserted above
    fi.assign_uids([b], ROOT)
    assert a["finding_uid"] == b["finding_uid"]           # B3-ID stable
    uid_a, _ = a["finding_uid"], b["finding_uid"]
    na = normalize_finding(dict(a, finding_id=None, finding_uid=None))
    nb = normalize_finding(dict(b, finding_id=None, finding_uid=None))
    assert na["finding_id"] != nb["finding_id"]           # uuid5 line-anchored
    assert uid_a  # noqa: F841  (both asserted above)


def test_g13_n7b_ordinal_rebinding_disclosed():
    tok = {"engine": "scanner.sast", "rule_id": "DUP_RULE",
           "file": ROOT + "\\src\\dup.py", "snippet": "same(x)"}
    before = [dict(tok, line=10), dict(tok, line=20)]
    fi.assign_uids(before, ROOT)
    u0, u1 = before[0]["finding_uid"], before[1]["finding_uid"]
    assert u0 != u1
    after = [dict(tok, line=5), dict(tok, line=10), dict(tok, line=20)]
    fi.assign_uids(after, ROOT)
    # same identity tuple for all members: ordinal-0/1 uid VALUES are the
    # same two values; the ordinal-2 uid is new (disclosed re-binding)
    vals = [f["finding_uid"] for f in after]
    assert sorted(vals[:2]) == sorted([u0, u1])
    assert vals[2] not in (u0, u1)
    # the ordinal-0 uid migrated to the NEW lowest-line instance (re-binding)
    assert after[0]["finding_uid"] == u0
    assert after[1]["finding_uid"] == u1


# ------------------------------------------------------ G4/G5/G7/G9/G10 ----
def test_g4_group_key_golden_formula():
    f = {"vuln_type": "ssrf", "file": "s.py", "line": 5, "rule_id": "SSRF",
         "engine": "scanner.sast", "snippet": "requests.get(u)",
         "group_key": "SSRF|s.py|5|requests.get(u)"}
    before = dict(f)
    fi.assign_uids([f], ROOT)
    assert f["group_key"] == before["group_key"] == "SSRF|s.py|5|requests.get(u)"
    assert root_key(dict(f)) == root_key(dict(before))          # byte-identical


def test_g5_uid_group_key_separation_and_dedup_invariance():
    rows = [_row(i, snip=f"x{i}()", ln=i + 1) for i in range(3)]
    rows = [dict(r, group_key=f"RULE_{i}|{r['file']}|{r['line']}") for i, r in enumerate(rows)]
    pre = deduplicate([dict(r) for r in rows])
    keyed = [dict(r, finding_uid=_uid("%02x" % (0x30 + i) * 16))
             for i, r in enumerate(rows)]
    post = deduplicate([dict(r) for r in keyed])
    assert [(f["rule_id"], f["file"], f["line"]) for f in pre] == \
        [(f["rule_id"], f["file"], f["line"]) for f in post]    # membership intact
    for f in keyed:
        assert f["finding_uid"] != f["group_key"]               # separation


def test_g5_severity_grouping_unchanged_by_uid_metadata():
    rows = [_row(i, snip=f"y{i}()", ln=i + 1) for i in range(4)]
    for r in rows:
        r["severity"] = "High"
    a = group_by_severity([dict(r) for r in rows])
    keyed = [dict(r, finding_uid=_uid("%02x" % (0x40 + i) * 16)) for i, r in enumerate(rows)]
    b = group_by_severity(keyed)
    assert [(f["rule_id"], f["file"], f["line"]) for f in a] == \
        [(f["rule_id"], f["file"], f["line"]) for f in b]


def test_g7_identical_code_twice_ordinals_distinct():
    tok = {"engine": "scanner.sast", "rule_id": "T6_RULE",
           "file": ROOT + "\\src\\t6.py", "snippet": "same(z)"}
    pair = [dict(tok, line=10), dict(tok, line=20)]
    fi.assign_uids(pair, ROOT)
    assert pair[0]["finding_uid"] != pair[1]["finding_uid"]     # ordinals 0/1
    pair2 = [dict(tok, line=10), dict(tok, line=20)]
    fi.assign_uids(pair2, ROOT)
    assert [f["finding_uid"] for f in pair] == [f["finding_uid"] for f in pair2]


def test_g9_degenerate_unruled_and_empty_snippet():
    f = {"engine": "scanner.sast", "file": ROOT + "\\src\\g9.py",
         "line": 1, "snippet": ""}              # no rule/vuln_type/title
    a = dict(f)
    b = dict(f)
    fi.assign_uids([a], ROOT)                   # separate runs (one call with
    fi.assign_uids([b], ROOT)                   # both would assign ordinals 0/1)
    assert a["finding_uid"] == b["finding_uid"]             # deterministic
    assert UID_RE.match(a["finding_uid"])
    expected = fi.UID_PREFIX + hashlib.sha256(
        f"b3id/v1|scanner.sast|UNRULED|src/g9.py|{hashlib.sha256(b'').hexdigest()}|0".encode()
    ).hexdigest()[:32]
    assert a["finding_uid"] == expected         # UNRULED token + sha256("") digest


def test_g10_legacy_golden_formulas():
    f = {"vuln_type": "ssrf", "file": "s.py", "line": 5, "rule_id": "SSRF",
         "engine": "scanner.sast", "snippet": "requests.get(u)",
         "group_key": "SSRF|s.py|5|requests.get(u)"}
    fp_before = hashlib.md5(
        f"{f['vuln_type']}|{f['file']}|{f['line']}".encode()).hexdigest()
    rk_before = root_key(dict(f))
    fi.assign_uids([f], ROOT)
    fp_after = hashlib.md5(
        f"{f['vuln_type']}|{f['file']}|{f['line']}".encode()).hexdigest()
    assert fp_before == fp_after                # fingerprint formula intact
    assert rk_before == root_key(dict(f))       # root_key intact
    assert f["group_key"] == "SSRF|s.py|5|requests.get(u)"  # engine formula intact


def test_g12_dedup_survivors_match_accepted_baseline():
    # Artifact-scoped (untracked baseline evidence on this host): re-runs
    # baseline procedure 10 (dedup mode) and diffs survivors against the
    # accepted baseline capture. Skips with a 1:1 reason when absent.
    base = Path(__file__).resolve().parents[1] / "audit_output" / \
        "b3id_phase_b_baseline_normalized" / "10_dedup_survivors.json"
    if not base.is_file():
        pytest.skip("accepted dedup baseline artifact absent (artifact-scoped)")
    from scanner import sast as _sast
    from core.analyzer import build_report_payload
    target = str(Path(__file__).resolve().parents[1] / "tests" / "vuln-test-corpus" / "sast")
    rows = _sast.scan_directory(target, workers=4)
    payload = build_report_payload([dict(r) for r in rows], [], target)
    surv = []
    for f in payload.get("findings") or []:
        occ = f.get("occurrences") or []
        surv.append({
            "key": [str(f.get("rule_id") or ""), str(f.get("file") or ""),
                    int(f.get("line") or 0)],
            "finding_uid": str(f.get("finding_uid") or ""),
            "snippet_sha256": hashlib.sha256(
                (f.get("snippet") or "").encode("utf-8", "replace")).hexdigest(),
            "snippet_len": len(f.get("snippet") or ""),
            "occurrence_count": len(occ),
            "occurrence_locs": sorted([[str(o.get("file") or ""),
                                        int(o.get("line") or 0)] for o in occ]),
        })
    surv.sort(key=lambda x: (x["key"], x["finding_uid"]))
    expected = json.loads(base.read_text(encoding="utf-8"))["survivors"]
    assert surv == expected                     # byte-identical (G12: zero diff)


# ===========================================================================
# Phase B Wave 3 -- presentation/report consumers (contract §10 Wave 3):
# Excel "Stable ID" column (§6.1 #4). The optional PDF identity column
# (§6.1 #8, "may be deferred again -- explicitly optional") is DEFERRED with
# disclosure; no PDF change is made in Phase B.
# ===========================================================================
from openpyxl import Workbook  # noqa: E402
from reporting.excel_report import _findings  # noqa: E402


def _excel_findings_ws(payload):
    wb = Workbook()
    ws = wb.active
    _findings(ws, payload)
    return ws


def _excel_column(ws, name):
    header = [str(c.value) for c in ws[2]]
    col = header.index(name) + 1
    return [ws.cell(row=r, column=col).value
            for r in range(3, ws.max_row + 1)]


def test_w3_excel_stable_id_column_present_uid_preferred():
    u = _uid("27" * 16)
    payload = {"grouped": [
        dict(_payload_finding(u), affected_files=["s.py"]),
        dict(_payload_finding(None, rule_id="R2", file="t.py", line=6,
                              finding_id=UUID5), affected_files=["t.py"]),
    ]}
    ws = _excel_findings_ws(payload)
    header = [str(c.value) for c in ws[2]]
    assert "Stable ID" in header                            # column present
    vals = _excel_column(ws, "Stable ID")
    assert vals == [u, ""]                  # uid carried; legacy row honest blank
    rule = _excel_column(ws, "Rule ID")
    assert rule == ["SSRF_HTTP", "R2"]                      # order unchanged vs payload


def test_w3_excel_row_order_and_counts_unchanged():
    us = [_uid("%02x" % (0x50 + i) * 16) for i in range(5)]
    payload = {"grouped": [
        dict(_payload_finding(us[i], rule_id=f"R{i}", file=f"f{i}.py",
                              line=i + 1), affected_files=[f"f{i}.py"])
        for i in range(5)]}
    ws = _excel_findings_ws(payload)
    assert _excel_column(ws, "Stable ID") == us
    hashes = _excel_column(ws, "#")
    assert hashes == [1, 2, 3, 4, 5]                        # positional retained
    assert ws.max_row == 2 + 5                              # parity counts


# ===========================================================================
# Phase B Wave 4 -- cross-wave integration (19novtask PART D W4): finding
# identity consistency from generation through every approved consumer.
# ===========================================================================
def _uid_payload():
    rows = [
        {"engine": "scanner.sast", "rule_id": "W4_A", "vuln_type": "x",
         "file": ROOT + "\\src\\w4a.py", "line": 3, "snippet": "aaa()",
         "severity": "High", "title": "A"},
        {"engine": "scanner.sast", "rule_id": "W4_B", "vuln_type": "y",
         "file": ROOT + "\\src\\w4b.py", "line": 4, "snippet": "bbb()",
         "severity": "Medium", "title": "B"},
    ]
    fi.assign_uids(rows, ROOT)
    return rows


def test_w4_uid_flows_to_every_approved_consumer():
    rows = _uid_payload()
    uids = [r["finding_uid"] for r in rows]
    payload = {"findings": [dict(r, finding_id=UUID5) for r in rows]}

    # SARIF machine surface (Wave 1)
    sarif = build_sarif(payload)
    assert [r["partialFingerprints"][SARIF_UID_KEY]
            for r in sarif["runs"][0]["results"]] == uids

    # webhook machine surface (Wave 1)
    webhook = build_findings_webhook_payload(payload)
    assert [f.get("finding_uid") for f in webhook["findings"]] == uids

    # consumer chains (Wave 2)
    for i, f in enumerate(payload["findings"]):
        assert _spa._row(f)["id"] == uids[i]
        assert _ci._finding_id(f, i) == uids[i]
        assert _fpi._deterministic_finding_id(f) == uids[i]
        ev = normalize_finding_evidence(f)
        assert ev.related_finding_id == uids[i]

    # presentation surface (Wave 3)
    ws = _excel_findings_ws({"grouped": [dict(f, affected_files=[f["file"]])
                                          for f in payload["findings"]]})
    assert _excel_column(ws, "Stable ID") == uids


def test_w4_sarif_webhook_json_agreement():
    rows = _uid_payload()
    payload = {"findings": [dict(r, finding_id=UUID5) for r in rows]}
    sarif = build_sarif(payload)
    webhook = build_findings_webhook_payload(payload)
    json_uids = [f["finding_uid"] for f in payload["findings"]]
    assert [r["partialFingerprints"][SARIF_UID_KEY]
            for r in sarif["runs"][0]["results"]] == json_uids
    assert [f["finding_uid"] for f in webhook["findings"]] == json_uids
    # legacy identity surfaces remain present and unchanged
    assert [r["partialFingerprints"]["primaryLocationLineHash"]
            for r in sarif["runs"][0]["results"]] == \
        [f["file"].replace("\\", "/") + f":{f['line']}:{f['rule_id']}"
         for f in payload["findings"]]
    assert all(f["finding_id"] == UUID5 for f in webhook["findings"])


def test_w4_legacy_payload_produces_no_uid_anywhere():
    # legacy artifact compatibility: a wholly uid-less payload flows through
    # every approved consumer with NO fabricated identity and byte-legacy
    # fallbacks (cross-surface N5).
    legacy = [
        {"engine": "scanner.sast", "rule_id": "LEG_1", "file": "l1.py",
         "line": 1, "snippet": "a()", "severity": "Low", "title": "L1",
         "finding_id": UUID5},
        {"engine": "scanner.sast", "rule_id": "LEG_2", "file": "l2.py",
         "line": 2, "snippet": "b()", "severity": "Low", "title": "L2"},
    ]
    payload = {"findings": legacy}
    sarif_repr = repr(build_sarif(payload))
    assert "b3id1-" not in sarif_repr
    assert "b3id1-" not in repr(build_findings_webhook_payload(payload))
    for i, f in enumerate(legacy):
        assert "b3id1-" not in repr(_spa._row(f))
        assert "b3id1-" not in repr(_ci._finding_id(f, i))
        assert "b3id1-" not in repr(_fpi._deterministic_finding_id(f))
    ws = _excel_findings_ws({"grouped": [dict(f, affected_files=[f["file"]])
                                          for f in legacy]})
    assert all(v in (None, "") for v in _excel_column(ws, "Stable ID"))


def test_w4_repeat_builds_deterministic():
    a = _uid_payload()
    b = _uid_payload()
    assert [r["finding_uid"] for r in a] == [r["finding_uid"] for r in b]
    pa = {"findings": [dict(r, finding_id=UUID5) for r in a]}
    pb = {"findings": [dict(r, finding_id=UUID5) for r in b]}
    sa = build_sarif(pa)
    sb = build_sarif(pb)
    assert sa["runs"][0]["results"] == sb["runs"][0]["results"]


def test_w4_error_and_failure_behavior_degenerate_rows():
    # consumers must not crash on degenerate identity data (contract §10 W4)
    weird = [
        {"engine": None, "rule_id": None, "file": None, "line": None,
         "snippet": None, "finding_id": None, "finding_uid": None},
        {"engine": "", "rule_id": "", "file": "", "line": 0, "snippet": "",
         "finding_id": "", "finding_uid": ""},
        {"finding_uid": 12345, "finding_id": 67890, "rule_id": "NUM"},
    ]
    for f in weird:
        _spa._row(f)
        _ci._finding_id(f, 0)
        _fpi._deterministic_finding_id(f)
        attack_graph.get_attack_paths([f])
    assert _ci._finding_id(weird[2], 0) == "12345"          # str() coercion
    assert _ci._finding_id({"finding_uid": ""}, 3) == "UNIDENTIFIED_FINDING_000004"
