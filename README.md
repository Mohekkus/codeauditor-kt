# Code Auditor for Kotlin

A single Docker image containing:

- **Semgrep CE** — source-code security patterns and suspicious constructs.
- **Detekt 1.23.8** — Kotlin code smells and complexity thresholds.
- **Gitleaks 8.30.1** — secret scanning of the working tree and committed Git history.
- **Trivy 0.77.0** — filesystem dependency vulnerabilities, misconfigurations, and license findings.

The container does not run the application, Gradle tests, migrations, or Docker Compose. It does not need a GitHub token or GitHub Actions. It does need outbound network access on its first run to download Semgrep rules and Trivy's vulnerability database.

## Windows PowerShell quick start

1. Clone or download this repository.
2. Open PowerShell in the repository folder.
3. Run:

```powershell
.\run-audit.ps1 -RepoPath "C:\Users\USER\IdeaProjects\schepad-app"
```

The launcher checks/builds the image from the current repository source on **every invocation**. Docker's layer cache reuses unchanged layers and rebuilds layers when `Dockerfile`, `audit.sh`, or `detekt.yml` changes. This prevents an old local image from continuing to run outdated scanner commands.

To force a complete rebuild without using cached layers and pull a fresh base image:

```powershell
.\run-audit.ps1 -RepoPath "C:\Users\USER\IdeaProjects\schepad-app" -Rebuild
```

To run one scanner only:

```powershell
.\run-audit.ps1 -RepoPath "C:\Users\USER\IdeaProjects\schepad-app" -Scan detekt
.\run-audit.ps1 -RepoPath "C:\Users\USER\IdeaProjects\schepad-app" -Scan semgrep
.\run-audit.ps1 -RepoPath "C:\Users\USER\IdeaProjects\schepad-app" -Scan secrets
.\run-audit.ps1 -RepoPath "C:\Users\USER\IdeaProjects\schepad-app" -Scan dependencies
```

The target can be any repository. Detekt analyzes Kotlin files; Semgrep, Gitleaks, and Trivy also inspect supported files in mixed-language repositories.

## Output

Reports are written to `<repo>/.code-audit-results/`:

| File | Contents |
|---|---|
| `semgrep.json` | Semgrep findings (JSON) |
| `detekt.md` | Kotlin findings (Markdown) |
| `detekt.sarif` | Kotlin findings (SARIF) |
| `gitleaks-files.json` | Secrets in current files, including uncommitted files |
| `gitleaks-history.json` | Secrets in committed Git history |
| `trivy.json` | Dependency / misconfiguration / license findings |
| `summary.txt` | Raw scanner exit codes |
| `logs/` | Full logs for each scanner |

The cache is kept outside the repository under `%LOCALAPPDATA%\CodeAuditorKT\cache`.

## Safety / behavior

- `/workspace` is mounted **read-only**. The scanners cannot edit project source files.
- Only `.code-audit-results` and the scanner cache are mounted writable.
- KtLint formatting is intentionally not run. This audit should not rewrite or mass-format the current codebase.
- Detekt scans Kotlin source files without adding a Detekt Gradle plugin or changing build scripts. CLI mode does not have Gradle compiler classpath/type resolution, so treat findings as static-review leads.
- Semgrep retrieves the explicit `p/default` ruleset from the Semgrep Registry and runs with metrics disabled (`--metrics=off`). This avoids the `--config auto` restriction when metrics are off. Trivy updates its vulnerability database as needed.
- Trivy's dependency results depend on the dependency manifests/lockfiles it can identify. This container does not resolve Gradle configurations or execute Gradle.
- Gitleaks history scanning needs the `.git` directory. If the repository is mounted without Git metadata, only the file scan runs.
- Scanner exit codes can be non-zero when findings are present. Review the generated reports and logs; a non-zero scanner result is not automatically a container/build failure.

## Manual Docker use

Build once from this folder:

```powershell
docker build -t codeauditor-kt:local .
```

Then run against a repository:

```powershell
docker run --rm --init `
  --mount "type=bind,source=C:\Users\USER\IdeaProjects\schepad-app,target=/workspace,readonly" `
  --mount "type=bind,source=C:\Users\USER\IdeaProjects\schepad-app\.code-audit-results,target=/reports" `
  codeauditor-kt:local all
```

Create the `.code-audit-results` folder before using the manual command.
