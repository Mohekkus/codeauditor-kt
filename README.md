# Code Auditor for Kotlin

A one-shot Docker-based static-analysis runner. It keeps the scanning tools disposable and adds a small project-level profile, persistent finding history, and normalized reports. No SonarQube server, database, dashboard service, or GitHub Actions is required.

## Included scanners

- **Semgrep CE 1.189.0** — security and code-pattern analysis (`p/default` by default; metrics disabled).
- **Detekt 1.23.8** — Kotlin maintainability and complexity analysis. The 1.x stable CLI is used rather than the current 2.0 alpha line.
- **Gitleaks 8.30.1** — secrets in the working tree and committed Git history.
- **Trivy 0.77.0** — dependency vulnerabilities, configuration issues, and licenses.

## Run

Clone this repository, open PowerShell in its directory, and run:

```powershell
.\run-audit.ps1 -RepoPath "C:\path\to\project"
```

The launcher builds the current auditor image on every invocation. Docker layer caching reuses unchanged layers. Add `-Rebuild` to bypass the build cache and pull a fresh base image. The optional `-Scan` parameter runs only one scanner (`semgrep`, `detekt`, `gitleaks`, or `trivy`); the default is `all`.

The scanned repository is mounted read-only. Reports and history are stored outside the target repository under `%LOCALAPPDATA%\CodeAuditorKT\projects\<project>-<path-hash>\reports`. This prevents scans from reading their own previous reports and keeps the project working tree clean. The launcher prints the exact output path.

## Project profile

The auditor looks for exactly one project-level file in the target repository root:

```text
.codeauditor.yml
```

If present, it is the active profile. If absent, built-in defaults are used and the result report identifies the effective default profile. The auditor does not create or modify the project profile automatically. Start from [`.codeauditor.example.yml`](.codeauditor.example.yml) and copy it to the target project as `.codeauditor.yml` when customization is needed.

Example:

```yaml
version: 1

scanners:
  semgrep:
    enabled: true
    config: p/default
    exclude: []
  detekt:
    enabled: true
    thresholds:
      LongMethod: 80
      ComplexMethod: 20
  gitleaks:
    enabled: true
    redact: 100
  trivy:
    enabled: true
    scanners: [vuln, misconfig, license]

ignore:
  # Ignore one rule in matching project-relative paths.
  - "detekt/LongMethod src/main/**/legacy/**"

  # Ignore one Semgrep rule in every path.
  - "semgrep/java.lang.security.audit.rule-id **"

  # Re-include a finding matched by an earlier broad ignore.
  - "!detekt/LongMethod src/main/important/**"
```

Ignore declarations are ordered. The last matching declaration wins. Each declaration is:

```text
[!]scanner/rule-id path-glob
```

Both the scanner/rule selector and path support wildcards. Paths are relative to the project root. `*` matches within one path segment, `**` can span directories, and a pattern without a slash matches any path segment. A declaration without a path glob defaults to `**`. Findings matched by the profile remain visible in reports as **false positives declared by the profile** but are excluded from actionable counts. The profile does not delete scanner evidence or change the underlying scanner result.

## Reports

Each run writes:

```text
reports/
├── report.html              # Human-readable, searchable and filterable
├── report.md                # AI-oriented audit summary and evidence
├── report.json              # Versioned normalized finding model
├── summary.json             # Compact machine-readable summary
├── effective-profile.yml    # Exact profile/defaults used for this run
├── effective-detekt.yml     # Generated Detekt config with profile thresholds
├── history/
│   └── findings.json        # Persistent fingerprint-based finding history
├── raw/                     # Original scanner reports
└── logs/                    # Scanner execution logs
```

`report.md` is the recommended input for AI-assisted review. `report.json` is the canonical structured output. Raw scanner reports remain available to verify normalization and preserve source-specific metadata.

## Finding history

Findings receive stable fingerprints based on scanner, rule, project-relative path, and source evidence (falling back to line and message when no evidence is available). Across runs the report distinguishes new, previously seen, recurring, and resolved findings.

A finding is not considered resolved when its scanner was disabled, skipped, or errored. A scanner must complete successfully before its previous findings can transition to resolved. History is stored outside the target repository and is scoped by the canonical project path.

History is observation, not approval: a previously seen finding is not automatically ignored. Only a matching `ignore` declaration in `.codeauditor.yml` marks it as a profile-declared false positive. Working-tree and committed-history secret findings are tracked as separate sources, and the source coverage must be complete before history can mark them resolved.

## Scope and limitations

- Static-analysis findings are leads, not proof of defects. Severity and confidence are separate fields.
- Detekt CLI mode does not load the scanned project's Gradle compiler classpath, so type-resolution-dependent analysis is unavailable.
- Trivy identifies dependencies from supported manifests/lockfiles; it does not execute Gradle dependency resolution.
- Gitleaks reports are redacted before persistence to avoid copying detected secret values into reports. The runner reserves exit code 2 for leak findings so exit code 1 remains an execution/configuration error rather than being mistaken for a completed scan.
- If a scanner errors, its status and log are included and prior findings from that scanner are retained in history.
- The project source tree is never modified. The only project file read specially by the auditor is `.codeauditor.yml`.

## Tool versions

Scanner and profile-parser versions are pinned in `Dockerfile` for repeatable builds. Semgrep rules are still retrieved from the Semgrep Registry when a scan runs, and Trivy refreshes its vulnerability database as needed.