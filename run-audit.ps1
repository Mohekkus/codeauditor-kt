param(
    [Parameter(Position = 0)]
    [string]$RepoPath = (Get-Location).Path,

    [Parameter(Position = 1)]
    [ValidateSet("all", "semgrep", "detekt", "gitleaks", "trivy")]
    [string]$Scan = "all",

    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"

$resolvedRepo = (Resolve-Path -LiteralPath $RepoPath).Path
if (-not (Test-Path -LiteralPath (Join-Path $resolvedRepo "build.gradle.kts")) -and
    -not (Test-Path -LiteralPath (Join-Path $resolvedRepo "settings.gradle.kts"))) {
    Write-Warning "The selected folder does not look like a Gradle Kotlin project. General scanners will still run."
}

$imageName = "codeauditor-kt:local"
$localRoot = Join-Path $env:LOCALAPPDATA "CodeAuditorKT"
$cachePath = Join-Path $localRoot "cache"

# Keep reports/history outside the target repository so scanners never scan their
# own previous output. Path hash prevents two projects with the same folder name
# from sharing profile history.
$repoName = Split-Path -Leaf $resolvedRepo
$safeName = ($repoName -replace '[^A-Za-z0-9._-]', '_')
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $repoBytes = [System.Text.Encoding]::UTF8.GetBytes($resolvedRepo.ToLowerInvariant())
    $repoHash = [BitConverter]::ToString($sha.ComputeHash($repoBytes)).Replace('-', '').Substring(0, 12).ToLowerInvariant()
}
finally {
    $sha.Dispose()
}
$projectDataPath = Join-Path (Join-Path $localRoot "projects") "$safeName-$repoHash"
$reportPath = Join-Path $projectDataPath "reports"
New-Item -ItemType Directory -Force -Path $reportPath, $cachePath | Out-Null

# PowerShell 7.3+ can promote native non-zero exit codes to PowerShell errors.
# This script intentionally handles Docker failures via $LASTEXITCODE instead.
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}

Push-Location $PSScriptRoot
try {
    # Always build from the current auditor source. Docker's layer cache reuses
    # unchanged layers and refreshes changed scripts/configuration.
    $buildArgs = @("build", "-t", $imageName)
    if ($Rebuild) {
        $buildArgs += @("--no-cache", "--pull")
    }

    Write-Host "Checking/building $imageName from the current tool source ..."
    docker @buildArgs .
    if ($LASTEXITCODE -ne 0) { throw "Docker image build failed." }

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