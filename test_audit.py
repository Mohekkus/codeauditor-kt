import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import audit


class AuditTests(unittest.TestCase):
    def test_gitignore_globs(self):
        self.assertTrue(audit.gitignore_match("src/main/Foo.kt", "src/**/*.kt"))
        self.assertTrue(audit.gitignore_match("src/Foo.kt", "src/**/*.kt"))
        self.assertTrue(audit.gitignore_match("src/generated/Foo.kt", "**/generated/**"))
        self.assertTrue(audit.gitignore_match("src/generated/Foo.kt", "*.kt"))
        self.assertFalse(audit.gitignore_match("src/Foo.java", "*.kt"))
        self.assertFalse(audit.gitignore_match("other/Foo.kt", "/src/**/*.kt"))

    def test_ignore_rules_last_match_wins(self):
        finding = audit.make_finding("detekt", "LongMethod", "src/main/Foo.kt", 10,
                                     "warning", "Long method", "medium", "fun load()")
        audit.apply_ignores([finding], ["detekt/LongMethod src/**", "!detekt/LongMethod src/main/**"])
        self.assertFalse(finding["ignored"])
        audit.apply_ignores([finding], ["!detekt/LongMethod src/main/**", "detekt/LongMethod src/**"])
        self.assertTrue(finding["ignored"])

    def test_evidence_fingerprint_survives_line_shift(self):
        a = audit.make_finding("detekt", "LongMethod", "src/Foo.kt", 10,
                               "warning", "Long method", "medium", "fun load() { return 1 }")
        b = audit.make_finding("detekt", "LongMethod", "src/Foo.kt", 30,
                               "warning", "Long method", "medium", "fun load() { return 1 }")
        self.assertEqual(a["fingerprint"], b["fingerprint"])

    def test_history_does_not_resolve_without_scanner_coverage(self):
        finding = audit.make_finding("detekt", "LongMethod", "src/Foo.kt", 10,
                                     "warning", "Long method", "medium", "fun load()")
        with tempfile.TemporaryDirectory() as tmp:
            original = audit.HISTORY
            audit.HISTORY = Path(tmp) / "history" / "findings.json"
            try:
                audit.update_history([finding], "run-1", "2026-12-14T00:00:00Z", {"detekt"})
                _, unresolved = audit.update_history([], "run-2", "2026-12-15T00:00:00Z", set())
                self.assertEqual(unresolved, [])
                state = json.loads(audit.HISTORY.read_text())
                self.assertEqual(next(iter(state["findings"].values()))["status"], "active")
                _, resolved = audit.update_history([], "run-3", "2026-12-16T00:00:00Z", {"detekt"})
                self.assertEqual(len(resolved), 1)
            finally:
                audit.HISTORY = original

    def test_project_output_never_modifies_target_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / ".codeauditor.yml"
            profile.write_text("version: 1\nignore: []\n")
            old_root = audit.ROOT
            audit.ROOT = root
            try:
                loaded, source, present = audit.load_profile()
                self.assertTrue(present)
                self.assertEqual(source, ".codeauditor.yml")
                self.assertEqual(loaded["scanners"]["semgrep"]["config"], "p/default")
            finally:
                audit.ROOT = old_root

    def test_gitleaks_worktree_and_history_dedupe_but_keep_scopes(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp)
            original_raw = audit.RAW
            audit.RAW = raw_dir
            try:
                item = [{"RuleID": "generic-api-key", "File": "src/Foo.kt", "StartLine": 12,
                         "Description": "Generic API Key", "Fingerprint": "not-used", "Secret": "REDACTED"}]
                (raw_dir / "gitleaks-files.json").write_text(json.dumps(item))
                (raw_dir / "gitleaks-history.json").write_text(json.dumps(item))
                findings = audit.parse_findings("gitleaks")
                self.assertEqual(len(findings), 1)
                self.assertEqual(set(findings[0]["scopes"]), {"gitleaks-files", "gitleaks-history"})
                self.assertNotIn("REDACTED", findings[0]["evidence"])
            finally:
                audit.RAW = original_raw

    def test_gitleaks_history_resolution_requires_each_prior_scope(self):
        finding = audit.make_finding("gitleaks", "generic-api-key", "src/Foo.kt", 12,
                                     "high", "Generic API Key", "high", "line 12", "secrets",
                                     scope="gitleaks-files")
        finding["scopes"] = ["gitleaks-files", "gitleaks-history"]
        with tempfile.TemporaryDirectory() as tmp:
            original = audit.HISTORY
            audit.HISTORY = Path(tmp) / "history" / "findings.json"
            try:
                audit.update_history([finding], "run-1", "2026-12-14T00:00:00Z", {"gitleaks-files", "gitleaks-history"})
                _, partial = audit.update_history([], "run-2", "2026-12-15T00:00:00Z", {"gitleaks-files"})
                self.assertEqual(partial, [])
                _, complete = audit.update_history([], "run-3", "2026-12-16T00:00:00Z", {"gitleaks-files", "gitleaks-history"})
                self.assertEqual(len(complete), 1)
            finally:
                audit.HISTORY = original

    def test_missing_profile_uses_defaults_without_creating_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_root = audit.ROOT
            audit.ROOT = Path(tmp)
            try:
                profile, source, present = audit.load_profile()
                self.assertFalse(present)
                self.assertEqual(source, "built-in defaults")
                self.assertEqual(profile["scanners"]["semgrep"]["config"], "p/default")
                self.assertFalse((Path(tmp) / ".codeauditor.yml").exists())
            finally:
                audit.ROOT = old_root

    def test_main_generates_all_report_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "sample-project"
            out = base / "reports"
            root.mkdir()
            out.mkdir()
            raw_dir = out / "raw"
            raw_dir.mkdir()
            (raw_dir / "semgrep.json").write_text(json.dumps({
                "results": [{"check_id": "test-rule", "path": "/workspace/src/Foo.kt",
                             "start": {"line": 7}, "extra": {"severity": "WARNING",
                             "message": "Example finding", "lines": "dangerousCall()",
                             "metadata": {"confidence": "HIGH"}}}]
            }))
            old_values = (audit.ROOT, audit.OUT, audit.RAW, audit.LOGS, audit.HISTORY)
            audit.ROOT = root
            audit.OUT = out
            audit.RAW = raw_dir
            audit.LOGS = out / "logs"
            audit.HISTORY = out / "history" / "findings.json"
            try:
                scans = [{"scanner": name, "status": "completed", "exitCode": 0}
                         for name in ("semgrep", "detekt", "gitleaks-files", "trivy")]
                with patch.object(audit, "execute_scanners", return_value=scans), \
                     patch.object(audit.sys, "argv", ["audit.py", "all"]):
                    self.assertEqual(audit.main(), 0)
                self.assertTrue((out / "report.html").is_file())
                self.assertTrue((out / "report.md").is_file())
                self.assertTrue((out / "report.json").is_file())
                self.assertTrue((out / "summary.json").is_file())
                report = json.loads((out / "report.json").read_text())
                self.assertEqual(report["findings"][0]["path"], "src/Foo.kt")
                self.assertEqual(report["findings"][0]["severity"], "medium")
                self.assertFalse((root / ".codeauditor.yml").exists())
            finally:
                audit.ROOT, audit.OUT, audit.RAW, audit.LOGS, audit.HISTORY = old_values

    def test_empty_ignore_list_in_profile_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".codeauditor.yml").write_text("version: 1\nignore: []\n")
            old_root = audit.ROOT
            audit.ROOT = root
            try:
                profile, _, present = audit.load_profile()
                self.assertTrue(present)
                self.assertEqual(profile["ignore"], [])
            finally:
                audit.ROOT = old_root

    def test_unknown_detekt_threshold_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".codeauditor.yml").write_text(
                "version: 1\nscanners:\n  detekt:\n    thresholds:\n      LongMetho: 80\n"
            )
            old_root = audit.ROOT
            audit.ROOT = root
            try:
                with self.assertRaisesRegex(RuntimeError, "unsupported Detekt threshold"):
                    audit.load_profile()
            finally:
                audit.ROOT = old_root

    def test_disabled_scanner_discards_stale_raw_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "raw"
            raw.mkdir()
            for name in ("semgrep.json", "detekt.sarif", "detekt.md", "gitleaks-files.json",
                         "gitleaks-history.json", "trivy.json"):
                (raw / name).write_text("stale")
            old_values = (audit.ROOT, audit.RAW)
            audit.ROOT, audit.RAW = root, raw
            try:
                profile = json.loads(json.dumps(audit.PROFILE_DEFAULTS))
                for scanner in audit.SCANNER_NAMES:
                    profile["scanners"][scanner]["enabled"] = False
                scans = audit.execute_scanners(profile, "all")
                self.assertEqual(len(scans), 4)
                self.assertTrue(all(x["status"] == "skipped" for x in scans))
                self.assertFalse(any((raw / name).exists() for name in (
                    "semgrep.json", "detekt.sarif", "detekt.md", "gitleaks-files.json",
                    "gitleaks-history.json", "trivy.json")))
            finally:
                audit.ROOT, audit.RAW = old_values

    def test_invalid_scanner_report_is_not_marked_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "raw"
            raw.mkdir()
            old_values = (audit.ROOT, audit.RAW)
            audit.ROOT, audit.RAW = root, raw
            try:
                profile = json.loads(json.dumps(audit.PROFILE_DEFAULTS))
                for scanner in ("detekt", "gitleaks", "trivy"):
                    profile["scanners"][scanner]["enabled"] = False
                def fake_run(name, command, expected_nonzero=None):
                    (raw / "semgrep.json").write_text("not-json")
                    return {"scanner": name, "status": "completed", "exitCode": 0}
                with patch.object(audit, "run_command", side_effect=fake_run):
                    scans = audit.execute_scanners(profile, "semgrep")
                self.assertEqual(scans[0]["status"], "error")
                self.assertIn("valid JSON", scans[0]["reason"])
            finally:
                audit.ROOT, audit.RAW = old_values

    def test_history_preserves_all_previously_observed_gitleaks_scopes(self):
        finding = audit.make_finding("gitleaks", "generic-api-key", "src/Foo.kt", 12,
                                     "high", "Generic API Key", "high", "line 12", "secrets",
                                     scope="gitleaks-files")
        finding["scopes"] = ["gitleaks-files", "gitleaks-history"]
        with tempfile.TemporaryDirectory() as tmp:
            original = audit.HISTORY
            audit.HISTORY = Path(tmp) / "history" / "findings.json"
            try:
                audit.update_history([finding], "run-1", "2026-12-14T00:00:00Z", {"gitleaks-files", "gitleaks-history"})
                current_file_only = dict(finding)
                current_file_only["scopes"] = ["gitleaks-files"]
                audit.update_history([current_file_only], "run-2", "2026-12-15T00:00:00Z", {"gitleaks-files"})
                state = json.loads(audit.HISTORY.read_text())
                record = next(iter(state["findings"].values()))
                self.assertEqual(set(record["scopes"]), {"gitleaks-files", "gitleaks-history"})
                _, unresolved = audit.update_history([], "run-3", "2026-12-16T00:00:00Z", {"gitleaks-files"})
                self.assertEqual(unresolved, [])
                _, resolved = audit.update_history([], "run-4", "2026-12-17T00:00:00Z", {"gitleaks-files", "gitleaks-history"})
                self.assertEqual(len(resolved), 1)
            finally:
                audit.HISTORY = original

    def test_trivy_same_advisory_for_different_packages_has_distinct_fingerprints(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp)
            original = audit.RAW
            audit.RAW = raw
            try:
                (raw / "trivy.json").write_text(json.dumps({"Results": [{"Target": "deps.lock", "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "library-a", "InstalledVersion": "1.0",
                     "Severity": "HIGH", "Title": "Example issue", "Description": "Shared description"},
                    {"VulnerabilityID": "CVE-2026-0001", "PkgName": "library-b", "InstalledVersion": "2.0",
                     "Severity": "HIGH", "Title": "Example issue", "Description": "Shared description"}
                ]}]}))
                findings = audit.parse_trivy()
                self.assertEqual(len(findings), 2)
                self.assertNotEqual(findings[0]["fingerprint"], findings[1]["fingerprint"])
            finally:
                audit.RAW = original

    def test_gitleaks_separates_leak_exit_from_execution_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "raw"
            raw.mkdir()
            (root / ".git").mkdir()
            old_values = (audit.ROOT, audit.RAW)
            audit.ROOT, audit.RAW = root, raw
            captured = []
            try:
                profile = json.loads(json.dumps(audit.PROFILE_DEFAULTS))
                for scanner in ("semgrep", "detekt", "trivy"):
                    profile["scanners"][scanner]["enabled"] = False
                def fake_run(name, command, expected_nonzero=None):
                    captured.append((name, command, expected_nonzero))
                    output_path = next(Path(command[i + 1]) for i, arg in enumerate(command[:-1])
                                       if arg == "--report-path")
                    output_path.write_text("[]")
                    return {"scanner": name, "status": "completed", "exitCode": 0}
                with patch.object(audit, "run_command", side_effect=fake_run):
                    scans = audit.execute_scanners(profile, "gitleaks")
                self.assertEqual(len(captured), 2)
                self.assertTrue(all("--exit-code=2" in command for _, command, _ in captured))
                self.assertTrue(all(codes == {2} for _, _, codes in captured))
                self.assertTrue(all(scan["status"] == "completed" for scan in scans))
            finally:
                audit.ROOT, audit.RAW = old_values

    def test_unknown_scanner_in_ignore_selector_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".codeauditor.yml").write_text(
                "version: 1\nignore:\n  - \"sonarqube/SomeRule **\"\n"
            )
            old_root = audit.ROOT
            audit.ROOT = root
            try:
                with self.assertRaisesRegex(RuntimeError, "unknown scanner"):
                    audit.load_profile()
            finally:
                audit.ROOT = old_root


if __name__ == "__main__":
    unittest.main(verbosity=2)