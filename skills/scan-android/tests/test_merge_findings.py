"""End-to-end tests for confirmed/needs-review merge behavior."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import merge_findings as mf  # noqa: E402
import build_verify_batches as vb  # noqa: E402

MERGE_SCRIPT = SCRIPTS / "merge_findings.py"


def _candidate(**override):
    item = {
        "file": "app/Foo.java", "line": 42, "rule_id": "R-SEC-001",
        "category": "security/hardcoded-secret", "severity": "critical",
        "title": "t", "evidence": "e", "why": "w", "repro": "r", "suggestion": "s",
    }
    item.update(override)
    return item


def _root(failure_mode="hardcoded-client-secret"):
    return {
        "primary_file": "app/Foo.java",
        "symbol": "Foo.report",
        "failure_mode": failure_mode,
    }


def _run(payload):
    with tempfile.TemporaryDirectory() as tmp:
        findings = Path(tmp) / "findings.json"
        review = Path(tmp) / "review.json"
        proc = subprocess.run(
            [sys.executable, str(MERGE_SCRIPT), "--findings", str(findings),
             "--needs-review", str(review)],
            input=json.dumps(payload), capture_output=True, text=True,
        )
        found_obj = json.loads(findings.read_text()) if findings.exists() else None
        review_obj = json.loads(review.read_text()) if review.exists() else None
        return proc, found_obj, review_obj


def _run_verified_glob(
    batch_count: int, verified_indices: list[int], *, skill_fingerprint=None,
):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        out = root / ".scan/tmp"
        out.mkdir(parents=True)
        (out / "project.json").write_text('{"config": {}}')
        (out / "scope.txt").write_text("")
        (out / "hunt_scope.txt").write_text("")
        (out / "context_scope.txt").write_text("")
        (out / "scope_meta.json").write_text("{}")
        (out / "run_manifest.json").write_text(json.dumps({
            "schema_version": 1,
            "source_only": True,
            "run_id": "merge-test",
            "skill_fingerprint": (
                mf.current_skill_fingerprint() if skill_fingerprint is None else skill_fingerprint
            ),
            "config_trusted": False,
            "config_fingerprint": hashlib.sha256(b"{}").hexdigest(),
            "effective_hunt_policy": {
                "samples": 2, "batch_size": 10, "token_budget": 24000,
            },
            "effective_excluded_engines": [],
        }))
        engine_results = out / "engine-results.json"
        engine_results.write_text(json.dumps({
            "status": "complete",
            "scan_complete": True,
            "configured_complete": True,
            "coverage_complete": True,
            "incomplete_engines": [],
            "coverage_gaps": [],
            "engines_used": ["semgrep"],
            "candidates": [],
            "engine_stats": [
                {"engine": "semgrep", "status": "complete"},
                {"engine": "detekt", "status": "not_applicable"},
                {"engine": "pmd", "status": "not_applicable"},
                {"engine": "lint", "status": "not_applicable"},
            ],
            "scope_snapshot": [],
            "scope_changed_during_scan": False,
            "config_fingerprint": hashlib.sha256(b"{}").hexdigest(),
            "config_trusted": False,
            "effective_excluded_engines": [],
        }))
        batch_files = []
        batch_receipts = []
        for index in range(batch_count):
            batch = out / f"verify_batch_{index}.json"
            batch.write_text("[]")
            batch_files.append(str(batch))
            batch_receipts.append({
                "file": str(batch),
                "candidates": 0,
                "sha256": hashlib.sha256(batch.read_bytes()).hexdigest(),
            })
        (out / "verify_coverage.json").write_text(json.dumps({
            "schema_version": 2,
            "coverage_ok": True,
            "candidates_input": 0,
            "candidates_batched": 0,
            "batches": batch_count,
            "batch_files": batch_files,
            "batch_receipts": batch_receipts,
            "candidate_ids_unique": 0,
            "inputs": [{
                "file": ".scan/tmp/engine-results.json",
                "candidates": 0,
                "sha256": hashlib.sha256(engine_results.read_bytes()).hexdigest(),
            }],
        }))
        for index in verified_indices:
            (out / f"verified_batch_{index}.json").write_text(
                json.dumps({
                    "batch": index,
                    "verification_complete": True,
                    "candidates_input": 0,
                    "candidates_adjudicated": 0,
                    "false_positive_count": 0,
                    "false_positive_ids": [],
                    "duplicates_merged_count": 0,
                    "confirmed": [],
                    "needs_review": [],
                })
            )
        findings = root / ".scan/findings.json"
        review = root / ".scan/needs-review.json"
        proc = subprocess.run(
            [sys.executable, str(MERGE_SCRIPT),
             "--verified-glob", ".scan/tmp/verified_batch_*.json",
             "--findings", str(findings), "--needs-review", str(review)],
            cwd=root, capture_output=True, text=True,
        )
        return proc, findings.exists(), review.exists()


class Predicates(unittest.TestCase):
    def test_origin_predicates(self):
        self.assertTrue(mf._needs_origin("perf/main-thread"))
        self.assertTrue(mf._needs_origin("security/sql-injection-data-flow"))
        self.assertTrue(mf._needs_origin("security/exported-unprotected"))
        self.assertFalse(mf._needs_origin("security/hardcoded-secret"))
        self.assertTrue(mf._has_origin({"dataflow_path": [{
            "file": "app/Foo.java", "line": 1, "message": "entry",
        }]}))
        self.assertFalse(mf._has_origin({"dataflow_path": []}))

    def test_engine_integrity_rejects_silently_omitted_adapters(self):
        problems = mf._engine_integrity_problems({
            "status": "complete",
            "scan_complete": True,
            "engine_stats": [{"engine": "semgrep", "status": "complete"}],
        })
        self.assertTrue(any("omitted engines" in problem for problem in problems))

    def test_engine_integrity_recomputes_summary_fields(self):
        stats = [
            {"engine": "semgrep", "status": "complete"},
            {"engine": "detekt", "status": "not_applicable"},
            {"engine": "pmd", "status": "partial"},
            {"engine": "lint", "status": "skipped", "reason": "not authorized"},
        ]
        problems = mf._engine_integrity_problems({
            "status": "complete",
            "scan_complete": True,
            "configured_complete": True,
            "coverage_complete": True,
            "incomplete_engines": [],
            "coverage_gaps": [],
            "engines_used": ["semgrep"],
            "engine_stats": stats,
        })
        self.assertTrue(any("overall status" in problem for problem in problems))
        self.assertTrue(any("configured_complete" in problem for problem in problems))
        self.assertTrue(any("coverage_complete" in problem for problem in problems))
        self.assertTrue(any("incomplete_engines" in problem for problem in problems))
        self.assertTrue(any("coverage_gaps" in problem for problem in problems))
        self.assertTrue(any("engines_used" in problem for problem in problems))


class MergeEndToEnd(unittest.TestCase):
    def test_verified_glob_rejects_missing_batch(self):
        proc, findings_exists, review_exists = _run_verified_glob(2, [0])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("verifier 批次不完整", proc.stderr)
        self.assertFalse(findings_exists)
        self.assertFalse(review_exists)

    def test_verified_glob_accepts_exact_coverage(self):
        proc, findings_exists, review_exists = _run_verified_glob(2, [0, 1])
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(findings_exists)
        self.assertTrue(review_exists)

    def test_verified_glob_rejects_skill_or_rule_drift(self):
        proc, findings_exists, review_exists = _run_verified_glob(
            1, [0], skill_fingerprint="stale-skill",
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("skill/rules changed", proc.stderr)
        self.assertTrue(findings_exists)
        self.assertTrue(review_exists)

    def test_adjudication_receipt_rejects_unaccounted_candidates(self):
        with self.assertRaises(ValueError):
            mf._validate_adjudication({
                "batch": 0,
                "candidates_input": 2,
                "candidates_adjudicated": 2,
                "false_positive_count": 0,
                "duplicates_merged_count": 0,
                "confirmed": [],
                "needs_review": [],
            }, Path("verified_batch_0.json"), 0, 2)

    def test_schema_id_and_bare_array_compatibility(self):
        proc, found, review = _run([_candidate()])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(found["schema_version"], 4)
        f = found["findings"][0]
        expected = hashlib.sha1(
            b"app/Foo.java:42:security/hardcoded-secret:R-SEC-001"
        ).hexdigest()
        self.assertEqual(f["id"], expected)
        self.assertEqual(f["end_line"], 42)
        self.assertEqual(review, {"schema_version": 2, "needs_review": []})

    def test_same_line_category_different_rule_is_preserved(self):
        _, found, _ = _run({"confirmed": [
            _candidate(rule_id="R-A"), _candidate(rule_id="R-B")
        ], "needs_review": []})
        self.assertEqual(len(found["findings"]), 2)

    def test_exact_duplicate_keeps_richer_evidence(self):
        _, found, _ = _run({"confirmed": [
            _candidate(evidence="x"), _candidate(evidence="much richer evidence")
        ], "needs_review": []})
        self.assertEqual(len(found["findings"]), 1)
        self.assertEqual(found["findings"][0]["evidence"], "much richer evidence")

    def test_cross_file_same_root_cause_merges_and_keeps_locations(self):
        first = _candidate(root_cause=_root(), source_candidate_ids=["a"],
                           provenance=[{"source_kind": "ai_hunter", "hunter_sample": 0}])
        second = _candidate(
            file="app/network_security_config.xml", line=8,
            category="security/cleartext-transport", rule_id="R-AI-034",
            root_cause=_root(), source_candidate_ids=["b"],
            provenance=[{"source_kind": "ai_hunter", "hunter_sample": 1}],
        )
        proc, found, _ = _run({"confirmed": [first, second], "needs_review": []})
        self.assertEqual(len(found["findings"]), 1)
        merged = found["findings"][0]
        self.assertEqual(merged["dedup_scope"], "root_cause")
        self.assertEqual(set(merged["source_candidate_ids"]), {"a", "b"})
        self.assertEqual(len(merged["related_locations"]), 2)
        self.assertEqual(json.loads(proc.stdout)["semantic_duplicates_merged"], 1)

    def test_missing_origin_moves_to_review(self):
        proc, found, review = _run({
            "confirmed": [_candidate(category="perf/main-thread")], "needs_review": []
        })
        self.assertEqual(found["findings"], [])
        self.assertEqual(len(review["needs_review"]), 1)
        stats = json.loads(proc.stdout)
        self.assertEqual(stats["moved_to_review_no_origin"], 1)

    def test_needs_review_accepts_relaxed_explanatory_fields(self):
        item = _candidate()
        item.pop("why")
        item.pop("repro")
        item.pop("suggestion")
        item["review_reason"] = "merged manifest unavailable"
        proc, _, review = _run({"confirmed": [], "needs_review": [item]})
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(review["needs_review"][0]["review_reason"], "merged manifest unavailable")

    def test_confirmed_wins_over_same_needs_review_item(self):
        confirmed = _candidate(dataflow_path=[{"file": "app/Foo.java", "line": 42}])
        review_item = _candidate(review_reason="uncertain")
        _, found, review = _run({
            "confirmed": [confirmed],
            "needs_review": [review_item],
        })
        self.assertEqual(len(found["findings"]), 1)
        self.assertEqual(review["needs_review"], [])

    def test_confirmed_wins_over_cross_file_review_with_same_root(self):
        confirmed = _candidate(
            root_cause=_root(), source_candidate_ids=["confirmed-id"],
            provenance=[{"source_kind": "tool_engine"}],
        )
        review_item = _candidate(
            file="app/Config.xml", line=9, category="security/cleartext",
            rule_id="R-AI-034", root_cause=_root(), review_reason="uncertain",
            missing_evidence=["release manifest"], source_candidate_ids=["review-id"],
            provenance=[{"source_kind": "ai_hunter"}],
        )
        proc, found, review = _run({"confirmed": [confirmed], "needs_review": [review_item]})
        self.assertEqual(len(found["findings"]), 1)
        self.assertEqual(review["needs_review"], [])
        self.assertEqual(
            set(found["findings"][0]["source_candidate_ids"]),
            {"confirmed-id", "review-id"},
        )
        self.assertEqual(
            found["findings"][0]["conflicting_review_evidence"][0]["missing_evidence"],
            ["release manifest"],
        )
        self.assertEqual(json.loads(proc.stdout)["confirmed_review_conflicts_resolved"], 1)

    def test_bad_confirmed_rejected(self):
        bad = _candidate()
        bad.pop("why")
        proc, found, _ = _run({"confirmed": [bad], "needs_review": []})
        self.assertEqual(proc.returncode, 2)
        self.assertIsNone(found)

    def test_empty_input_writes_both_outputs(self):
        proc, found, review = _run({"confirmed": [], "needs_review": []})
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(found, {"schema_version": 4, "findings": []})
        self.assertEqual(review, {"schema_version": 2, "needs_review": []})

    def test_verified_output_requires_root_cause_and_provenance(self):
        input_items = [{"candidate_id": "c1"}]
        with self.assertRaisesRegex(ValueError, "root_cause"):
            mf._validate_adjudication({
                "batch": 0, "candidates_input": 1, "candidates_adjudicated": 1,
                "false_positive_count": 0, "duplicates_merged_count": 0,
                "false_positive_ids": [],
                "confirmed": [_candidate()], "needs_review": [],
            }, Path("verified_batch_0.json"), 0, input_items)

    def test_verified_provenance_count_is_conserved(self):
        item = _candidate(
            root_cause=_root(), source_candidate_ids=["c1", "c2"],
            provenance=[{"source_kind": "ai_hunter"}],
        )
        mf._validate_adjudication({
            "batch": 0, "candidates_input": 2, "candidates_adjudicated": 2,
            "false_positive_count": 0, "false_positive_ids": [],
            "duplicates_merged_count": 1,
            "confirmed": [item], "needs_review": [],
        }, Path("verified_batch_0.json"), 0, [
            {"candidate_id": "c1", "provenance": [{"source_kind": "ai_hunter"}]},
            {"candidate_id": "c2", "provenance": [{"source_kind": "ai_hunter"}]},
        ])

    def test_false_positive_ids_must_exactly_partition_input(self):
        inputs = [
            {"candidate_id": "c1", "provenance": [{"source_kind": "tool_engine"}]},
            {"candidate_id": "c2", "provenance": [{"source_kind": "tool_engine"}]},
        ]
        with self.assertRaisesRegex(ValueError, "false_positive_ids"):
            mf._validate_adjudication({
                "batch": 0, "candidates_input": 2, "candidates_adjudicated": 2,
                "false_positive_count": 2, "false_positive_ids": ["c1"],
                "duplicates_merged_count": 0, "confirmed": [], "needs_review": [],
            }, Path("verified_batch_0.json"), 0, inputs)

    def test_false_positive_requires_reason_and_source_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            source = repo / "A.kt"
            source.write_text("fun safe() = Unit\n")
            inputs = [{"candidate_id": "c1", "file": "A.kt", "line": 1}]
            payload = {
                "false_positive_ids": ["c1"],
                "false_positive_details": [{
                    "candidate_id": "c1", "reason": "guard rejects external input",
                    "evidence": [{
                        "file": "A.kt", "line": 1, "message": "validated guard",
                        "snippet": "fun safe() = Unit",
                    }],
                }],
            }
            mf._validate_false_positive_details(repo, payload, Path("verified.json"), inputs)
            payload["false_positive_details"][0]["evidence"][0]["snippet"] = "not in source"
            with self.assertRaisesRegex(ValueError, "不是源码原样片段"):
                mf._validate_false_positive_details(repo, payload, Path("verified.json"), inputs)
            payload.pop("false_positive_details")
            with self.assertRaisesRegex(ValueError, "结构化排除证据"):
                mf._validate_false_positive_details(repo, payload, Path("verified.json"), inputs)

    def test_verified_locations_reject_out_of_range_lines_and_empty_origin_nodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "A.kt").write_text("fun f() = Unit\n")
            with self.assertRaisesRegex(ValueError, "超出文件行数"):
                mf._validate_verified_locations(repo, {
                    "file": "A.kt", "line": 999, "evidence": "fun f()",
                }, Path("verified.json"))
            with self.assertRaisesRegex(ValueError, "缺少 file"):
                mf._validate_verified_locations(repo, {
                    "file": "A.kt", "line": 1, "evidence": "fun f()",
                    "dataflow_path": [{}],
                }, Path("verified.json"))
            with self.assertRaisesRegex(ValueError, "原样源码片段"):
                mf._validate_verified_locations(repo, {
                    "file": "A.kt", "line": 1,
                    "evidence": "this text is not in source",
                }, Path("verified.json"), require_source_evidence=True)

    def test_verify_batch_mutation_after_build_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            engine = repo / "engine-results.json"
            engine.write_text('{"candidates": []}')
            coverage = vb.build(repo, [engine], repo / ".scan/tmp")
            coverage_path = repo / ".scan/tmp/verify_coverage.json"
            mf._validate_verify_coverage_artifacts(coverage, repo, coverage_path)
            batch = repo / ".scan/tmp/verify_batch_0.json"
            batch.write_text(batch.read_text() + "\n")
            with self.assertRaisesRegex(ValueError, "分批后发生变化|生成后发生变化"):
                mf._validate_verify_coverage_artifacts(coverage, repo, coverage_path)


if __name__ == "__main__":
    unittest.main()
