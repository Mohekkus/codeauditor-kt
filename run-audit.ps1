param(
    [Parameter(Position = 0)]
    [string]$RepoPath = (Get-Location).Path,

    [Parameter(Position = 1)]
    [ValidateSet("all", "semgrep", "detekt", "kotlin", "gitleaks", "secrets", "trivy", "dependencies")]
    [string]$Scan = "all",

    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"

$resolvedRepo = (Resolve-Path -LiteralPath $RepoPath).Path
if (-not (Test-Path -LiteralPath (Join-Path $resolvedRepo "build.gradle.kts")) -and
    -not (Test-Path -LiteralPath (Join-Path $resolvedRepo "settings.gradle.kts"))) {
    Write-Warning "The selected folder does not look like a Gradle Kotlin project: $resolvedRepo"
}

$imageName = "schepad-code-audit:local"
$reportPath = Join-Path $resolvedRepo ".code-audit-results"
$cachePath = Join-Path $env:LOCALAPPDATA "SchepadCodeAudit\cache"
New-Item -ItemType Directory -Force -Path $reportPath, $cachePath | Out-Null

# PowerShell 7.3+ can promote native non-zero exit codes to PowerShell errors.
# This script intentionally handles Docker failures via $LASTEXITCODE instead.
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}

Push-Location $PSScriptRoot
try {
    # `docker image inspect` writes an error to stderr when the image is absent.
    # `image ls --quiet` returns an empty result instead, which is normal on first run.
    $imageIds = @(docker image ls --quiet $imageName 2>$null)
    $dockerExitCode = $LASTEXITCODE
    if ($dockerExitCode -ne 0) {
        throw "Could not query Docker images. Confirm that Docker is installed and its engine is running."
    }

    $imageExists = $imageIds.Count -gt 0
    if (-not $imageExists -or $Rebuild) {
        Write-Host "Building $imageName ..."
        docker build --pull -t $imageName .
        if ($LASTEXITCODE -ne 0) { throw "Docker image build failed." }
    }

    Write-Host "Scanning: $resolvedRepo"
    Write-Host "Reports:  $reportPath"
    docker run --rm --init `
        --mount "type=bind,source=$resolvedRepo,target=/workspace,readonly" `
        --mount "type=bind,source=$reportPath,target=/reports" `
        --mount "type=bind,source=$cachePath,target=/root/.cache" `
        -e "SEMGREP_SEND_METRICS=off" `
        $imageName $Scan
    if ($LASTEXITCODE -ne 0) { throw "The audit container exited with code $LASTEXITCODE. Check the reports folder." }
}
finally {
    Pop-Location
}
