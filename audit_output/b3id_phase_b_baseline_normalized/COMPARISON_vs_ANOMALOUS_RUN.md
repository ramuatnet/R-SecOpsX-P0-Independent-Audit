# COMPARISON — normalized frozen-cache baseline vs the anomalous live-cache attempt

**Date:** 2026-11-19 · Deliverable #10 of the normalized-rerun authorization. Evidence-only; no reruns.

| Dimension | Anomalous live-cache attempt (`../b3id_phase_b_baseline/`) | Normalized frozen-cache runs (`this directory`) |
|---|---|---|
| Advisory source | live `data/.vuln_cache.json` + live OSV (TTL-triggered refreshes) | committed pin `tests/replay/vuln_cache_pinned.json` (`9d7aa226…`) via the reviewed `replay._pin_advisory_state` mechanism |
| Run 2a result | 5 failed / 5,220 passed / 74 skipped (1:20:27) | **3 failed / 5,222 passed / 74 skipped** (15:57) |
| Failure identities | 3 documented + `test_sca_family_scores_zero_false_positives` (pom.xml FP `GHSA-h383-gmxw-35v2` = CVE-2026-34479) + `test_the_committed_corpus_is_measurable` (SCA-VULN-DEP recall 55/58) | **exactly the 3 documented identities** |
| The two SCA anomalies | FAIL (root-caused: external advisory drift + TTL cache dependency — `ROOT_CAUSE_INVESTIGATION.md`) | **PASS in every frozen run** (pin answers 58/58 claims; contains no GHSA-h383) — live confirmation of the root-cause analysis |
| Inter-run variances | stopped at run 2a (condition 8) | T116 (2b only, PROBABLE environmental, owner-accepted with disclosure); t119 live-daemon skip flip (run 3 only, pending ratification) |
| Cache side effects | live cache churned `7f6c2260…` → `ad35c9ce…` (33 keys re-fetched, 3 batches) | **none** — pin byte-for-byte unchanged; live cache unchanged |
| Execution time | ~80 min (network waits) | ~16–18 min per run (air-gapped) |
| Evidence completeness | interrupted at run 2a | runs 2a/2b/3 + instruments 5–11 + RECONCILIATION + skip identities (first-ever) |

**Conclusion:** the frozen-pin mode removed both demonstrated nondeterminism sources (external advisory drift, TTL churn) and restored the documented baseline identity set exactly (3 documented failures), while producing zero cache side effects. The SCA anomalies vanish under the pin by construction, as the root-cause investigation predicted. The residual variances (T116, t119) are host-environment classes orthogonal to the advisory mechanism.
