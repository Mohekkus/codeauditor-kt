#!/usr/bin/env python3
"""One-shot multi-scanner runner and report normalizer for Code Auditor."""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(os.environ.get("AUDIT_ROOT", "/workspace")).resolve()
OUT = Path(os.environ.get("AUDIT_OUT", "/reports")).resolve()
RAW = OUT / "raw"
LOGS = OUT / "logs"
HISTORY = OUT / "history" / "findings.json"
PROFILE_NAME = ".codeauditor.yml"
PROFILE_DEFAULTS: dict[str, Any] = {
    "version": 1,
    "scanners": {
        "semgrep": {"enabled": True, "config": "p/default", "exclude": []},
        "detekt": {
            "enabled": True,
            "thresholds": {
                "LongMethod": 80,
                "ComplexMethod": 20,
                "LargeClass": 600,
                "NestedBlockDepth": 5,
                "LongParameterList": 8,
                "TooManyFunctions": 20,
            },
        },
        "gitleaks": {"enabled": True, "redact": 100, "config": None},
        "trivy": {"enabled": True, "scanners": ["vuln", "misconfig", "license"], "severity": [], "skip_dirs": []},
    },
    "ignore": [],
}
SCANNER_NAMES = ("semgrep", "detekt", "gitleaks", "trivy")
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(result.get(key), dict) and isinstance(value, dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_profile() -> tuple[dict[str, Any], str, bool]:
    profile_path = ROOT / PROFILE_NAME
    if not profile_path.is_file():
        return PROFILE_DEFAULTS, "built-in defaults", False
    try:
        loaded = yaml.safe_load(profile_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise RuntimeError(f"Cannot read {PROFILE_NAME}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise RuntimeError(f"{PROFILE_NAME} must contain a YAML mapping at its root.")
    version = loaded.get("version", 1)
    if version != 1:
        raise RuntimeError(f"Unsupported {PROFILE_NAME} version {version!r}; supported version is 1.")
    profile = deep_merge(PROFILE_DEFAULTS, loaded)
    if not isinstance(profile.get("scanners"), dict):
        raise RuntimeError(f"{PROFILE_NAME}: 'scanners' must be a mapping.")
    unknown_scanners = sorted(set(profile["scanners"]) - set(SCANNER_NAMES))
    if unknown_scanners:
        raise RuntimeError(f"{PROFILE_NAME}: unsupported scanner(s): {', '.join(unknown_scanners)}.")
    if not isinstance(profile.get("ignore"), list) or not all(isinstance(x, str) for x in profile["ignore"]):
        raise RuntimeError(f"{PROFILE_NAME}: 'ignore' must be a list of quoted pattern strings (use 'ignore: []' when empty).")
    for scanner in SCANNER_NAMES:
        cfg = profile["scanners"].get(scanner)
        if not isinstance(cfg, dict):
            raise RuntimeError(f"{PROFILE_NAME}: scanners.{scanner} must be a mapping.")
        if not isinstance(cfg.get("enabled", True), bool):
            raise RuntimeError(f"{PROFILE_NAME}: scanners.{scanner}.enabled must be true or false.")
    for scanner, key in (("semgrep", "exclude"), ("detekt", "excludes"), ("trivy", "skip_dirs"), ("trivy", "severity")):
        value = profile["scanners"][scanner].get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise RuntimeError(f"{PROFILE_NAME}: scanners.{scanner}.{key} must be a list of strings.")
    trivy_scanners = profile["scanners"]["trivy"].get("scanners", [])
    supported_trivy_scanners = {"vuln", "misconfig", "secret", "license"}
    if (not isinstance(trivy_scanners, list) or not trivy_scanners
            or not all(isinstance(item, str) and item in supported_trivy_scanners for item in trivy_scanners)):
        raise RuntimeError(f"{PROFILE_NAME}: scanners.trivy.scanners must contain one or more of vuln, misconfig, secret, license.")
    severity_values = profile["scanners"]["trivy"].get("severity", [])
    supported_severity = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    if any(item.upper() not in supported_severity for item in severity_values):
        raise RuntimeError(f"{PROFILE_NAME}: scanners.trivy.severity contains an unsupported severity.")
    thresholds = profile["scanners"]["detekt"].get("thresholds", {})
    allowed_thresholds = set(PROFILE_DEFAULTS["scanners"]["detekt"]["thresholds"])
    if not isinstance(thresholds, dict) or any(not isinstance(v, int) or isinstance(v, bool) or v < 1 for v in thresholds.values()):
        raise RuntimeError(f"{PROFILE_NAME}: scanners.detekt.thresholds must contain positive integer values.")
    unknown_thresholds = sorted(set(thresholds) - allowed_thresholds)
    if unknown_thresholds:
        raise RuntimeError(f"{PROFILE_NAME}: unsupported Detekt threshold(s): {', '.join(unknown_thresholds)}.")
    semgrep_config = profile["scanners"]["semgrep"].get("config")
    if not isinstance(semgrep_config, str) or not semgrep_config.strip():
        raise RuntimeError(f"{PROFILE_NAME}: scanners.semgrep.config must be a non-empty string.")
    redact = profile["scanners"]["gitleaks"].get("redact", 100)
    if not isinstance(redact, int) or isinstance(redact, bool) or not 0 <= redact <= 100:
        raise RuntimeError(f"{PROFILE_NAME}: scanners.gitleaks.redact must be an integer from 0 to 100.")
    for raw_rule in profile["ignore"]:
        rule = raw_rule.strip()
        if rule.startswith("!"):
            rule = rule[1:].strip()
        selector = rule.split(None, 1)[0] if rule else ""
        scanner_selector = selector.split("/", 1)[0]
        if not selector or "/" not in selector or not selector.split("/", 1)[1]:
            raise RuntimeError(f"{PROFILE_NAME}: invalid ignore declaration {raw_rule!r}; expected '[!]scanner/rule-id path-glob'.")
        if scanner_selector not in SCANNER_NAMES and not any(char in scanner_selector for char in "*?["):
            raise RuntimeError(f"{PROFILE_NAME}: unknown scanner in ignore declaration {raw_rule!r}.")
    return profile, str(profile_path.relative_to(ROOT)), True


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def write_json(path: Path, value: Any) -> None:
    atomic_write(path, json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n")


def scanner_enabled(profile: dict[str, Any], scanner: str) -> bool:
    return bool(profile["scanners"].get(scanner, {}).get("enabled", True))


def run_command(name: str, command: list[str], expected_nonzero: set[int] | None = None) -> dict[str, Any]:
    LOGS.mkdir(parents=True, exist_ok=True)
    started = utc_now()
    try:
        proc = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, check=False)
        output = proc.stdout or ""
        code = proc.returncode
    except FileNotFoundError as exc:
        output = f"Executable not found: {exc}\n"
        code = 127
    except Exception as exc:  # scanner boundary: preserve failure and continue other checks
        output = f"Scanner invocation failed: {type(exc).__name__}: {exc}\n"
        code = 126
    atomic_write(LOGS / f"{name}.log", output)
    expected_nonzero = expected_nonzero or set()
    return {
        "scanner": name,
        "command": command,
        "startedAt": started,
        "finishedAt": utc_now(),
        "exitCode": code,
        "status": "completed" if code == 0 or code in expected_nonzero else "error",
        "log": f"logs/{name}.log",
        "outputPreview": output[:1200],
    }


def valid_json_report(path: Path, expected: str) -> bool:
    """Return true only when a scanner produced a parseable report of the expected shape."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if expected == "semgrep":
        return isinstance(document, dict) and isinstance(document.get("results"), list)
    if expected == "sarif":
        return isinstance(document, dict) and isinstance(document.get("runs"), list)
    if expected == "gitleaks":
        return isinstance(document, list)
    if expected == "trivy":
        return isinstance(document, dict) and ("Results" in document)
    return False


def detekt_config(profile: dict[str, Any]) -> Path:
    base_path = Path(os.environ.get("AUDIT_DETEKT_CONFIG", str(Path(__file__).with_name("detekt.yml"))))
    base = yaml.safe_load(base_path.read_text(encoding="utf-8")) or {}
    thresholds = profile["scanners"]["detekt"].get("thresholds", {})
    rules = base.setdefault("complexity", {})
    for rule, value in thresholds.items():
        if rule not in rules or not isinstance(value, int) or value < 1:
            continue
        target = rules[rule]
        if rule == "LongParameterList":
            target["functionThreshold"] = value
            target["constructorThreshold"] = value
        elif rule == "TooManyFunctions":
            for key in ("thresholdInFiles", "thresholdInClasses", "thresholdInInterfaces", "thresholdInObjects", "thresholdInEnums"):
                target[key] = value
        else:
            target["threshold"] = value
    output = OUT / "effective-detekt.yml"
    atomic_write(output, yaml.safe_dump(base, sort_keys=False, allow_unicode=True))
    return output


def source_paths() -> list[str]:
    excluded = {"build", ".gradle", ".idea", ".git", ".code-audit-results", "node_modules"}
    dirs: set[str] = set()
    for path in ROOT.rglob("*.kt"):
        if any(part in excluded for part in path.parts):
            continue
        dirs.add(str(path.parent))
    return sorted(dirs)


def execute_scanners(profile: dict[str, Any], mode: str) -> list[dict[str, Any]]:
    RAW.mkdir(parents=True, exist_ok=True)
    scans: list[dict[str, Any]] = []
    selected = set(SCANNER_NAMES if mode == "all" else [mode])

    if "semgrep" in selected:
        (RAW / "semgrep.json").unlink(missing_ok=True)
        cfg = profile["scanners"]["semgrep"]
        if not cfg.get("enabled", True):
            scans.append({"scanner": "semgrep", "status": "skipped", "reason": "disabled by project profile"})
        else:
            command = ["semgrep", "scan", "--config", str(cfg.get("config", "p/default")),
                       "--metrics=off", "--json", "--output", str(RAW / "semgrep.json")]
            for pattern in [".code-audit-results/**", *cfg.get("exclude", [])]:
                command.extend(["--exclude", str(pattern)])
            command.append(str(ROOT))
            scan = run_command("semgrep", command)
            if scan.get("status") == "completed" and not valid_json_report(RAW / "semgrep.json", "semgrep"):
                scan["status"] = "error"
                scan["reason"] = "Semgrep did not produce a valid JSON report."
            scans.append(scan)

    if "detekt" in selected:
        (RAW / "detekt.sarif").unlink(missing_ok=True)
        (RAW / "detekt.md").unlink(missing_ok=True)
        cfg = profile["scanners"]["detekt"]
        if not cfg.get("enabled", True):
            scans.append({"scanner": "detekt", "status": "skipped", "reason": "disabled by project profile"})
        else:
            inputs = source_paths()
            if not inputs:
                scans.append({"scanner": "detekt", "status": "skipped", "reason": "no Kotlin files found"})
            else:
                effective_config = detekt_config(profile)
                command = ["detekt", "--input", ",".join(inputs), "--base-path", str(ROOT),
                           "--config", str(effective_config), "--build-upon-default-config"]
                excludes = ["**/.code-audit-results/**", *cfg.get("excludes", [])]
                if excludes:
                    command.extend(["--excludes", ",".join(excludes)])
                command.extend(["--report", f"md:{RAW / 'detekt.md'}", "--report", f"sarif:{RAW / 'detekt.sarif'}"])
                detekt_scan = run_command("detekt", command, expected_nonzero={2})
                if detekt_scan.get("status") == "completed" and not valid_json_report(RAW / "detekt.sarif", "sarif"):
                    detekt_scan["status"] = "error"
                    detekt_scan["reason"] = "Detekt did not produce a valid SARIF report."
                scans.append(detekt_scan)

    if "gitleaks" in selected:
        (RAW / "gitleaks-files.json").unlink(missing_ok=True)
        (RAW / "gitleaks-history.json").unlink(missing_ok=True)
        cfg = profile["scanners"]["gitleaks"]
        if not cfg.get("enabled", True):
            scans.append({"scanner": "gitleaks", "status": "skipped", "reason": "disabled by project profile"})
        else:
            redact = str(cfg.get("redact", 100))
            command = ["gitleaks", "dir", "--no-banner", "--exit-code=2", f"--redact={redact}", "--report-format", "json",
                       "--report-path", str(RAW / "gitleaks-files.json")]
            if cfg.get("config"):
                command.extend(["--config", str(ROOT / str(cfg["config"]))])
            command.append(str(ROOT))
            file_scan = run_command("gitleaks-files", command, expected_nonzero={2})
            if file_scan.get("status") == "completed" and not valid_json_report(RAW / "gitleaks-files.json", "gitleaks"):
                file_scan["status"] = "error"
                file_scan["reason"] = "Gitleaks did not produce a valid working-tree JSON report."
            scans.append(file_scan)
            if (ROOT / ".git").exists():
                command = ["gitleaks", "git", "--no-banner", "--exit-code=2", f"--redact={redact}", "--report-format", "json",
                           "--report-path", str(RAW / "gitleaks-history.json")]
                if cfg.get("config"):
                    command.extend(["--config", str(ROOT / str(cfg["config"]))])
                command.append(str(ROOT))
                history_scan = run_command("gitleaks-history", command, expected_nonzero={2})
                if history_scan.get("status") == "completed" and not valid_json_report(RAW / "gitleaks-history.json", "gitleaks"):
                    history_scan["status"] = "error"
                    history_scan["reason"] = "Gitleaks did not produce a valid Git-history JSON report."
                scans.append(history_scan)
            else:
                scans.append({"scanner": "gitleaks-history", "status": "skipped", "reason": "no .git metadata mounted"})

    if "trivy" in selected:
        (RAW / "trivy.json").unlink(missing_ok=True)
        cfg = profile["scanners"]["trivy"]
        if not cfg.get("enabled", True):
            scans.append({"scanner": "trivy", "status": "skipped", "reason": "disabled by project profile"})
        else:
            scanners = cfg.get("scanners", ["vuln", "misconfig", "license"])
            command = ["trivy", "fs", "--scanners", ",".join(scanners)]
            skip_dirs = [".git", ".gradle", "build", ".idea", ".code-audit-results", *cfg.get("skip_dirs", [])]
            for directory in skip_dirs:
                command.extend(["--skip-dirs", str(ROOT / directory)])
            if cfg.get("severity"):
                command.extend(["--severity", ",".join(cfg["severity"])])
            command.extend(["--format", "json", "--output", str(RAW / "trivy.json"), str(ROOT)])
            scan = run_command("trivy", command)
            if scan.get("status") == "completed" and not valid_json_report(RAW / "trivy.json", "trivy"):
                scan["status"] = "error"
                scan["reason"] = "Trivy did not produce a valid JSON report."
            scans.append(scan)

    return scans


def rel_path(value: Any) -> str:
    raw = str(value or "").replace("\\", "/")
    raw = re.sub(r"^file://", "", raw)
    raw = re.sub(r"^/workspace/?", "", raw)
    if raw.startswith(str(ROOT).replace("\\", "/")):
        raw = raw[len(str(ROOT).replace("\\", "/")):].lstrip("/")
    if raw.startswith("./"):
        raw = raw[2:]
    return raw or "(unknown)"


def normalize_severity(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    mapping = {
        "blocker": "critical", "critical": "critical", "error": "high", "high": "high",
        "major": "medium", "warning": "medium", "moderate": "medium", "medium": "medium",
        "minor": "low", "low": "low", "info": "info", "informational": "info", "note": "info",
    }
    return mapping.get(text, "unknown")


def normalize_confidence(value: Any, default: str = "medium") -> str:
    text = str(value or default).strip().lower()
    return text if text in {"high", "medium", "low"} else default


def make_finding(scanner: str, rule_id: str, path: Any, line: Any, severity: Any,
                 message: Any, confidence: Any = "medium", evidence: Any = None,
                 category: str | None = None, url: str | None = None,
                 scope: str | None = None, fingerprint_context: str | None = None) -> dict[str, Any]:
    normalized_path = rel_path(path)
    try:
        line_number = int(line) if line is not None else None
    except (ValueError, TypeError):
        line_number = None
    message_text = re.sub(r"\s+", " ", str(message or "No description supplied.")).strip()
    evidence_text = str(evidence or "").strip()
    identity_context = fingerprint_context or evidence_text or f"line:{line_number or '?'}:{message_text}"
    identity_context = re.sub(r"\s+", " ", identity_context).strip()[:500]
    # Use source evidence when available so line shifts do not change identity.
    # Fall back to the line and message when the scanner provides no snippet.
    identity = "|".join([scanner, str(rule_id), normalized_path, identity_context])
    fingerprint = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    return {
        "id": fingerprint,
        "fingerprint": fingerprint,
        "scanner": scanner,
        "scope": scope or scanner,
        "scopes": [scope or scanner],
        "ruleId": str(rule_id or "unknown"),
        "category": category or scanner,
        "path": normalized_path,
        "line": line_number,
        "severity": normalize_severity(severity),
        "confidence": normalize_confidence(confidence),
        "message": message_text,
        "evidence": evidence_text[:2000],
        "url": url,
    }


def parse_semgrep() -> list[dict[str, Any]]:
    path = RAW / "semgrep.json"
    if not path.exists():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    findings = []
    for item in document.get("results", []):
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        start = item.get("start") or {}
        references = metadata.get("references") or []
        reference_url = references[0] if isinstance(references, list) and references else (
            references if isinstance(references, str) else None
        )
        findings.append(make_finding(
            "semgrep", item.get("check_id", "unknown"), item.get("path"), start.get("line"),
            extra.get("severity"), extra.get("message"), metadata.get("confidence", "medium"),
            extra.get("lines") or extra.get("metavars") or "", metadata.get("category"), reference_url,
        ))
    return findings


def parse_sarif_detekt() -> list[dict[str, Any]]:
    path = RAW / "detekt.sarif"
    if not path.exists():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    findings = []
    for run in document.get("runs", []):
        rules = {r.get("id"): r for r in (run.get("tool", {}).get("driver", {}).get("rules", []))}
        for item in run.get("results", []):
            locations = item.get("locations") or []
            physical = ((locations[0].get("physicalLocation") or {}) if locations else {})
            artifact = physical.get("artifactLocation") or {}
            region = physical.get("region") or {}
            rule_id = item.get("ruleId", "unknown")
            rule = rules.get(rule_id) or {}
            message = (item.get("message") or {}).get("text") or rule.get("shortDescription", {}).get("text")
            snippet = (region.get("snippet") or {}).get("text")
            findings.append(make_finding(
                "detekt", rule_id, artifact.get("uri"), region.get("startLine"),
                item.get("level", "warning"), message, "medium", snippet,
                "maintainability", rule.get("helpUri"),
            ))
    return findings


def parse_gitleaks_file(path: Path, scope: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    findings = []
    if not isinstance(document, list):
        return findings
    for item in document:
        findings.append(make_finding(
            "gitleaks", item.get("RuleID", "secret-detection"), item.get("File"), item.get("StartLine"),
            "high", item.get("Description") or f"Potential secret detected by rule {item.get('RuleID', 'unknown')}.",
            "high", f"StartLine: {item.get('StartLine', '')}; Description: {item.get('Description', '')}",
            "secrets", scope=scope,
        ))
    return findings


def parse_trivy() -> list[dict[str, Any]]:
    path = RAW / "trivy.json"
    if not path.exists():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    findings = []
    for result in document.get("Results") or []:
        target = result.get("Target")
        for vuln in result.get("Vulnerabilities") or []:
            rule_id = vuln.get("VulnerabilityID", "vulnerability")
            message = f"{vuln.get('PkgName', 'Package')} {vuln.get('InstalledVersion', '')}: {vuln.get('Title') or vuln.get('Description') or rule_id}"
            if vuln.get("FixedVersion"):
                message += f" (fixed in {vuln['FixedVersion']})"
            package_identity = "|".join(str(vuln.get(key) or "") for key in
                                         ("PkgName", "InstalledVersion", "PkgPath", "LayerID"))
            findings.append(make_finding("trivy", rule_id, target, None, vuln.get("Severity"), message,
                                         "high", vuln.get("Description"), "vulnerability", vuln.get("PrimaryURL"),
                                         fingerprint_context=package_identity))
        for misconfig in result.get("Misconfigurations") or []:
            cause = misconfig.get("CauseMetadata") or {}
            findings.append(make_finding(
                "trivy", misconfig.get("ID", "misconfiguration"), target, cause.get("StartLine"),
                misconfig.get("Severity"), misconfig.get("Title") or misconfig.get("Message"), "medium",
                misconfig.get("Message") or misconfig.get("Description"), "misconfiguration",
                misconfig.get("PrimaryURL"),
            ))
        for license_item in result.get("Licenses") or []:
            findings.append(make_finding(
                "trivy", license_item.get("Name", "license"), target, None, "info",
                f"License detected: {license_item.get('Name', 'unknown')}", "medium",
                license_item.get("Category", ""), "license", None,
                fingerprint_context="|".join(str(license_item.get(key) or "") for key in ("PkgName", "Name", "FilePath")),
            ))
    return findings


def parse_findings(profile_mode: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if profile_mode in {"all", "semgrep"}:
        findings.extend(parse_semgrep())
    if profile_mode in {"all", "detekt"}:
        findings.extend(parse_sarif_detekt())
    if profile_mode in {"all", "gitleaks"}:
        findings.extend(parse_gitleaks_file(RAW / "gitleaks-files.json", "gitleaks-files"))
        findings.extend(parse_gitleaks_file(RAW / "gitleaks-history.json", "gitleaks-history"))
    if profile_mode in {"all", "trivy"}:
        findings.extend(parse_trivy())
    unique: dict[str, dict[str, Any]] = {}
    for finding in findings:
        existing = unique.get(finding["fingerprint"])
        if existing:
            existing["scopes"] = sorted(set(existing.get("scopes", [existing.get("scope", existing["scanner"])]) + finding.get("scopes", [finding.get("scope", finding["scanner"])])))
            if SEVERITY_RANK[finding["severity"]] > SEVERITY_RANK[existing["severity"]]:
                existing["severity"] = finding["severity"]
        else:
            unique[finding["fingerprint"]] = finding
    return list(unique.values())


def gitignore_match(path: str, pattern: str) -> bool:
    """Match a project-relative path with gitignore-style *, **, and ? semantics."""
    pattern = pattern.replace("\\", "/").strip()
    if not pattern:
        return False
    anchored = pattern.startswith("/")
    if anchored:
        pattern = pattern[1:]
    directory_only = pattern.endswith("/")
    pattern = pattern.rstrip("/")
    tokens: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if index + 1 < len(pattern) and pattern[index + 1] == "*":
                index += 2
                if index < len(pattern) and pattern[index] == "/":
                    tokens.append("(?:.*/)?")
                    index += 1
                else:
                    tokens.append(".*")
                continue
            tokens.append("[^/]*")
        elif char == "?":
            tokens.append("[^/]")
        else:
            tokens.append(re.escape(char))
        index += 1
    expression = "".join(tokens)
    if not anchored and "/" not in pattern:
        expression = r"(?:^|.*/)" + expression
    expression = "^" + expression + (r"(?:/.*)?$" if directory_only else "$")
    return re.match(expression, path) is not None


def apply_ignores(findings: list[dict[str, Any]], ignore_rules: list[str]) -> None:
    parsed: list[tuple[bool, str, str]] = []
    for raw in ignore_rules:
        rule = raw.strip()
        if not rule or rule.startswith("#"):
            continue
        negate = rule.startswith("!")
        if negate:
            rule = rule[1:].strip()
        parts = rule.split(None, 1)
        selector = parts[0]
        path_pattern = parts[1] if len(parts) > 1 else "**"
        parsed.append((not negate, selector, path_pattern))

    for finding in findings:
        ignored = False
        matched: str | None = None
        scanner_rule = f"{finding['scanner']}/{finding['ruleId']}"
        for should_ignore, selector, path_pattern in parsed:
            selector_match = fnmatch.fnmatchcase(scanner_rule, selector)
            path_match = gitignore_match(finding["path"], path_pattern)
            if selector_match and path_match:
                ignored = should_ignore
                matched = f"{'!' if not should_ignore else ''}{selector} {path_pattern}"
        finding["ignored"] = ignored
        finding["falsePositive"] = ignored
        finding["reviewStatus"] = "false_positive" if ignored else "unreviewed"
        finding["ignorePattern"] = matched if ignored else None
        finding["actionable"] = not ignored


def update_history(findings: list[dict[str, Any]], run_id: str, timestamp: str,
                   covered_scanners: set[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    old: dict[str, Any] = {"schemaVersion": 1, "findings": {}, "runs": []}
    if HISTORY.exists():
        try:
            loaded = json.loads(HISTORY.read_text(encoding="utf-8"))
            if (isinstance(loaded, dict) and loaded.get("schemaVersion") == 1
                    and isinstance(loaded.get("findings"), dict) and isinstance(loaded.get("runs"), list)):
                old = loaded
            else:
                backup = HISTORY.with_name(f"findings.invalid-{int(dt.datetime.now().timestamp())}.json")
                shutil.copy2(HISTORY, backup)
        except (OSError, json.JSONDecodeError):
            # Preserve the malformed old file for diagnosis rather than overwriting it.
            backup = HISTORY.with_name(f"findings.corrupt-{int(dt.datetime.now().timestamp())}.json")
            shutil.copy2(HISTORY, backup)
    history_findings = old.setdefault("findings", {})
    current_ids = {f["fingerprint"] for f in findings}
    resolved_this_run: list[dict[str, Any]] = []
    for finding in findings:
        previous = history_findings.get(finding["fingerprint"])
        if previous:
            state = "recurring" if previous.get("status") == "resolved" else "previously_seen"
            first_seen = previous.get("firstSeen", timestamp)
            seen_count = int(previous.get("seenCount", 0)) + 1
        else:
            state, first_seen, seen_count = "new", timestamp, 1
        finding["history"] = {"state": state, "firstSeen": first_seen, "lastSeen": timestamp, "seenCount": seen_count}
        current_scopes = set(finding.get("scopes", [finding.get("scope", finding["scanner"])]))
        previous_scopes = set(previous.get("scopes", [previous.get("scope", previous.get("scanner"))])) if previous else set()
        retained_scopes = sorted(current_scopes | previous_scopes)
        history_findings[finding["fingerprint"]] = {
            "fingerprint": finding["fingerprint"], "scanner": finding["scanner"],
            "scope": finding.get("scope", finding["scanner"]), "scopes": retained_scopes,
            "ruleId": finding["ruleId"],
            "path": finding["path"], "line": finding["line"], "severity": finding["severity"],
            "message": finding["message"], "firstSeen": first_seen, "lastSeen": timestamp,
            "seenCount": seen_count, "status": "active", "lastRunId": run_id,
        }
    for fingerprint, record in history_findings.items():
        if (fingerprint not in current_ids and record.get("status") == "active"
                and set(record.get("scopes", [record.get("scope", record.get("scanner"))])).issubset(covered_scanners)):
            record["status"] = "resolved"
            record["resolvedAt"] = timestamp
            resolved_this_run.append({**record, "history": {"state": "resolved", "firstSeen": record.get("firstSeen"),
                                                               "lastSeen": record.get("lastSeen"),
                                                               "seenCount": record.get("seenCount", 0)},
                                      "ignored": False, "actionable": False})
    old["schemaVersion"] = 1
    old["lastRunAt"] = timestamp
    old.setdefault("runs", []).append({"runId": run_id, "timestamp": timestamp,
                                        "findingCount": len(findings),
                                        "actionableCount": sum(1 for f in findings if f.get("actionable")),
                                        "ignoredCount": sum(1 for f in findings if f.get("ignored"))})
    old["runs"] = old["runs"][-50:]
    write_json(HISTORY, old)
    return old, resolved_this_run


def build_summary(findings: list[dict[str, Any]], resolved: list[dict[str, Any]], scans: list[dict[str, Any]]) -> dict[str, Any]:
    current = [f for f in findings]
    actionable = [f for f in current if not f.get("ignored")]
    counts = {level: sum(1 for f in actionable if f["severity"] == level)
              for level in ("critical", "high", "medium", "low", "info", "unknown")}
    return {
        "totalCurrent": len(current), "actionable": len(actionable),
        "ignored": sum(1 for f in current if f.get("ignored")),
        "falsePositive": sum(1 for f in current if f.get("falsePositive")),
        "new": sum(1 for f in current if f.get("history", {}).get("state") == "new"),
        "recurring": sum(1 for f in current if f.get("history", {}).get("state") == "recurring"),
        "previouslySeen": sum(1 for f in current if f.get("history", {}).get("state") == "previously_seen"),
        "resolvedThisRun": len(resolved), "bySeverity": counts,
        "scannerErrors": [s["scanner"] for s in scans if s.get("status") == "error"],
        "scanners": {s["scanner"]: s.get("status") for s in scans},
    }


def markdown_report(document: dict[str, Any]) -> str:
    meta, summary = document["run"], document["summary"]
    lines = [
        f"# Code Audit Report — {meta['project']}", "",
        f"- Run ID: `{meta['runId']}`", f"- Timestamp: `{meta['timestamp']}`",
        f"- Commit: `{meta.get('commit') or 'not available'}`",
        f"- Profile: `{meta['profile']['source']}`",
        f"- Profile file present: `{str(meta['profile']['present']).lower()}`", "",
        "## Executive summary", "",
        f"- Current findings: **{summary['totalCurrent']}**",
        f"- Actionable: **{summary['actionable']}**",
        f"- Profile-declared false positives: **{summary['falsePositive']}**",
        f"- New: **{summary['new']}**; recurring: **{summary['recurring']}**; previously seen: **{summary['previouslySeen']}**",
        f"- Resolved this run: **{summary['resolvedThisRun']}**", "",
        "### Actionable severity distribution", "",
    ]
    for level, count in summary["bySeverity"].items():
        lines.append(f"- {level.title()}: {count}")
    lines += ["", "## Scanner execution", ""]
    for scan in document["scans"]:
        lines.append(f"- **{scan['scanner']}**: {scan.get('status', 'unknown')}" +
                     (f" (exit {scan['exitCode']})" if "exitCode" in scan else "") +
                     (f" — {scan['reason']}" if scan.get("reason") else ""))
    lines += ["", "## Findings", ""]
    if not document["findings"]:
        lines.append("No findings were returned by the selected scanners.")
    for finding in sorted(document["findings"], key=lambda x: (-SEVERITY_RANK[x["severity"]], x["path"], x["line"] or 0)):
        state = finding.get("history", {}).get("state", "unknown")
        ignored = " — **FALSE POSITIVE (DECLARED IN PROFILE)**" if finding.get("falsePositive") else ""
        lines += [
            f"### [{finding['severity'].upper()}] {finding['ruleId']} — {finding['path']}:{finding.get('line') or '?'}{ignored}",
            "",
            f"- Finding ID: `{finding['fingerprint']}`",
            f"- Scanner: `{finding['scanner']}` (source: {', '.join(finding.get('scopes', [finding['scanner']]))})",
            f"- Category: `{finding['category']}`",
            f"- Confidence: **{finding['confidence']}**",
            f"- Review status: `{finding.get('reviewStatus', 'unreviewed')}`",
            f"- History: `{state}` (seen {finding.get('history', {}).get('seenCount', 1)} times)",
            f"- Message: {finding['message']}",
        ]
        if finding.get("ignorePattern"):
            lines.append(f"- Matching false-positive declaration: `{finding['ignorePattern']}`")
        if finding.get("url"):
            lines.append(f"- Reference: {finding['url']}")
        if finding.get("evidence"):
            lines += ["", "**Evidence:**", "", "```text", finding["evidence"].replace("```", "'''"), "```"]
        lines.append("")
    if document["resolved"]:
        lines += ["## Resolved since previous run", ""]
        for finding in document["resolved"]:
            lines.append(f"- `{finding['fingerprint']}` — {finding['ruleId']} at `{finding['path']}`: {finding['message']}")
    lines += ["", "## Effective profile", "", "The effective profile is saved beside this report as `effective-profile.yml`.", "", "```yaml",
              yaml.safe_dump(document["profile"], sort_keys=False, allow_unicode=True).rstrip(), "```", "",
              "Findings declared false positive by the profile remain listed above and are excluded only from actionable counts.", "",
              "## Limitations", "",
              "Static-analysis results are leads, not proof of defects. Validate findings against source context and runtime behavior.",
              "A scanner marked as errored or skipped did not provide complete coverage for its area.", ""]
    return "\n".join(lines)


def html_report(document: dict[str, Any]) -> str:
    summary = document["summary"]
    findings = document["findings"]
    cards = []
    for f in findings:
        state = f.get("history", {}).get("state", "unknown")
        badges = [f['severity'].upper(), f['scanner'], state]
        if f.get("falsePositive"):
            badges.append("FALSE POSITIVE")
        evidence = f.get("evidence") or "No additional evidence provided by the scanner."
        cards.append(f"""<article class="finding" data-severity="{html.escape(f['severity'])}" data-scanner="{html.escape(f['scanner'])}" data-ignored="{str(bool(f.get('ignored'))).lower()}" data-search="{html.escape((f['ruleId']+' '+f['path']+' '+f['message']).lower(), quote=True)}">
<div class="badges">{''.join(f'<span>{html.escape(x)}</span>' for x in badges)}</div>
<h3><code>{html.escape(f['ruleId'])}</code></h3><p class="where"><code>{html.escape(f['path'])}:{f.get('line') or '?'}</code></p>
<p>{html.escape(f['message'])}</p><p class="meta">Confidence: {html.escape(f['confidence'])} · ID: <code>{html.escape(f['fingerprint'])}</code></p>
{f'<p class="muted">Declared false positive by profile: <code>{html.escape(f.get("ignorePattern") or "")}</code></p>' if f.get('falsePositive') else ''}
<details><summary>Evidence and scanner metadata</summary><pre>{html.escape(evidence)}</pre></details>
</article>""")
    body = "\n".join(cards) or '<p class="empty">No findings were returned by the selected scanners.</p>'
    resolved_cards = "\n".join(
        f'<article class="resolved-finding"><div class="badges"><span>RESOLVED</span><span>{html.escape(f.get("scanner", "unknown"))}</span></div>'
        f'<h3>{html.escape(f.get("message", ""))}</h3><p class="where"><code>{html.escape(f.get("path", "(unknown)"))}:{f.get("line") or "?"}</code> · Rule <code>{html.escape(f.get("ruleId", "unknown"))}</code></p>'
        f'<p class="meta">ID: <code>{html.escape(f.get("fingerprint", ""))}</code></p></article>'
        for f in document["resolved"]
    ) or '<p class="muted">No findings were resolved in this run.</p>'
    project = html.escape(document["run"]["project"])
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Code Audit — {project}</title>
<style>
:root{{color-scheme:light dark;--bg:Canvas;--fg:CanvasText;--line:color-mix(in srgb,CanvasText 18%,transparent);--muted:color-mix(in srgb,CanvasText 65%,transparent)}}*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}}main{{max-width:1100px;margin:32px auto;padding:0 20px}}h1{{margin-bottom:4px}}.muted,.meta,.where{{color:var(--muted)}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:22px 0}}.stat,.finding{{border:1px solid var(--line);border-radius:12px;padding:14px}}.stat b{{display:block;font-size:25px}}.filters{{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0}}input,select{{padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg)}}input{{flex:1;min-width:220px}}.finding{{margin:12px 0}}.finding h3{{margin:8px 0}}.badges{{display:flex;gap:6px;flex-wrap:wrap}}.badges span{{font-size:11px;border:1px solid var(--line);border-radius:20px;padding:2px 8px}}code,pre{{font-family:ui-monospace,monospace}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:color-mix(in srgb,CanvasText 6%,Canvas);padding:12px;border-radius:8px}}details{{margin-top:10px}}.empty{{padding:24px;border:1px dashed var(--line);border-radius:12px}}footer{{margin:28px 0;color:var(--muted);font-size:13px}}
</style></head><body><main><h1>Code Audit Report</h1><div class="muted">{project} · {html.escape(document['run']['timestamp'])} · Profile: {html.escape(document['run']['profile']['source'])}</div>
<section class="grid"><div class="stat"><b>{summary['totalCurrent']}</b>Current findings</div><div class="stat"><b>{summary['actionable']}</b>Actionable</div><div class="stat"><b>{summary['falsePositive']}</b>False positives</div><div class="stat"><b>{summary['new']}</b>New</div><div class="stat"><b>{summary['resolvedThisRun']}</b>Resolved</div></section>
<div class="grid">{''.join(f'<div class="stat"><b>{summary["bySeverity"][level]}</b>{level.title()}</div>' for level in ('critical','high','medium','low','info'))}</div>
<div class="filters"><input id="q" placeholder="Search findings…"><select id="severity"><option value="">All severities</option>{''.join(f'<option>{x}</option>' for x in ('critical','high','medium','low','info','unknown'))}</select><select id="scanner"><option value="">All scanners</option>{''.join(f'<option>{x}</option>' for x in SCANNER_NAMES)}</select><select id="ignored"><option value="">All review states</option><option value="false">Actionable only</option><option value="true">False positives only</option></select></div>
<section id="findings">{body}</section><h2>Resolved since previous run</h2><section id="resolved">{resolved_cards}</section>
<h2>Effective profile</h2><details><summary>View effective project settings</summary><pre>{html.escape(yaml.safe_dump(document['profile'], sort_keys=False, allow_unicode=True))}</pre></details>
<footer>Generated by Code Auditor · Findings are static-analysis leads, not proof of defects. See report.md for the AI-oriented review summary and report.json for structured data.</footer></main>
<script>const controls=['q','severity','scanner','ignored'].map(id=>document.getElementById(id));function apply(){{const[q,s,c,i]=controls.map(x=>x.value.toLowerCase());document.querySelectorAll('.finding').forEach(el=>{{const ok=(!q||el.dataset.search.includes(q))&&(!s||el.dataset.severity===s)&&(!c||el.dataset.scanner===c)&&(!i||el.dataset.ignored===i);el.hidden=!ok}})}}controls.forEach(x=>x.addEventListener('input',apply));</script></body></html>'''


def git_commit() -> str | None:
    try:
        proc = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one-shot static analysis and generate normalized reports.")
    parser.add_argument("mode", nargs="?", choices=["all", "semgrep", "detekt", "gitleaks", "trivy"], default="all")
    args = parser.parse_args()
    if not ROOT.is_dir():
        print(f"ERROR: target repository not found: {ROOT}", file=sys.stderr)
        return 2

    OUT.mkdir(parents=True, exist_ok=True)
    for directory in (RAW, LOGS):
        directory.mkdir(parents=True, exist_ok=True)
    run_id, timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"), utc_now()
    try:
        profile, profile_source, profile_present = load_profile()
    except RuntimeError as exc:
        print(f"PROFILE ERROR: {exc}", file=sys.stderr)
        return 2
    atomic_write(OUT / "effective-profile.yml", yaml.safe_dump(profile, sort_keys=False, allow_unicode=True))
    print(f"Project: {ROOT.name}")
    print(f"Profile: {profile_source}")

    scans = execute_scanners(profile, args.mode)
    findings = parse_findings(args.mode)
    apply_ignores(findings, profile.get("ignore", []))
    completed = {s.get("scanner") for s in scans if s.get("status") == "completed"}
    covered_scanners: set[str] = set()
    for scanner in ("semgrep", "detekt", "trivy"):
        if scanner in completed:
            covered_scanners.add(scanner)
    # Gitleaks working-tree and committed-history scans have separate coverage.
    # A failed or unavailable history scan must not resolve its previous findings.
    covered_scanners.update(name for name in ("gitleaks-files", "gitleaks-history") if name in completed)
    history, resolved = update_history(findings, run_id, timestamp, covered_scanners)
    summary = build_summary(findings, resolved, scans)
    document = {
        "schemaVersion": 1,
        "run": {"runId": run_id, "timestamp": timestamp, "project": ROOT.name, "commit": git_commit(),
                "profile": {"file": PROFILE_NAME, "source": profile_source, "present": profile_present}},
        "profile": profile,
        "summary": summary,
        "scans": scans,
        "findings": findings,
        "resolved": resolved,
    }
    write_json(OUT / "report.json", document)
    write_json(OUT / "summary.json", {"schemaVersion": 1, "run": document["run"], "summary": summary, "scans": scans})
    atomic_write(OUT / "report.md", markdown_report(document))
    atomic_write(OUT / "report.html", html_report(document))

    print(f"Findings: {summary['totalCurrent']} total, {summary['actionable']} actionable, {summary['ignored']} ignored")
    print(f"Resolved since previous run: {summary['resolvedThisRun']}")
    print(f"Reports: {OUT}")
    if summary["scannerErrors"]:
        print("Scanner errors: " + ", ".join(summary["scannerErrors"]))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())