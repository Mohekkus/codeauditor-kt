#!/usr/bin/env bash
set -u

ROOT="/workspace"
OUT="/reports"
LOGS="$OUT/logs"
mkdir -p "$OUT" "$LOGS"
: > "$OUT/summary.txt"

if [[ ! -d "$ROOT" ]]; then
  echo "ERROR: /workspace is not mounted." >&2
  exit 2
fi

record() {
  local name="$1"; shift
  local log="$LOGS/${name}.log"
  echo
  echo "========== ${name} =========="
  echo "Command: $*"
  set +e
  "$@" >"$log" 2>&1
  local code=$?
  set -e
  printf '%-18s exit=%s log=%s\n' "$name" "$code" "logs/${name}.log" | tee -a "$OUT/summary.txt"
  # Keep console output readable while preserving the complete log in reports.
  sed -n '1,100p' "$log"
  if [[ $(wc -l < "$log") -gt 100 ]]; then
    echo "... output truncated here; see $log for the complete log."
  fi
}

scan_semgrep() {
  # Use an explicit ruleset because --config auto requires Semgrep metrics to be enabled.
  # Keep metrics disabled and use the general security/code-quality ruleset instead.
  record semgrep semgrep scan --config p/default --metrics=off --json \
    --output "$OUT/semgrep.json" "$ROOT"
}

scan_detekt() {
  local inputs
  inputs="$(find "$ROOT" -type f -name '*.kt' \
    ! -path '*/build/*' ! -path '*/.gradle/*' ! -path '*/.idea/*' \
    -printf '%h\n' | sort -u | paste -sd, -)"
  if [[ -z "$inputs" ]]; then
    echo "No Kotlin source files found; skipping Detekt." | tee -a "$OUT/summary.txt"
    return
  fi
  record detekt detekt --input "$inputs" --base-path "$ROOT" \
    --config /opt/audit/detekt.yml --build-upon-default-config \
    --report "md:$OUT/detekt.md" --report "sarif:$OUT/detekt.sarif"
}

scan_gitleaks() {
  # File scan catches uncommitted files; Git scan checks committed history.
  record gitleaks-files gitleaks dir --no-banner --redact=100 \
    --report-format json --report-path "$OUT/gitleaks-files.json" "$ROOT"
  if [[ -d "$ROOT/.git" ]]; then
    record gitleaks-history gitleaks git --no-banner --redact=100 \
      --report-format json --report-path "$OUT/gitleaks-history.json" "$ROOT"
  else
    echo "No .git directory mounted; history scan skipped." | tee -a "$OUT/summary.txt"
  fi
}

scan_trivy() {
  record trivy trivy fs --scanners vuln,misconfig,license \
    --skip-dirs "$ROOT/.git" --skip-dirs "$ROOT/.gradle" \
    --skip-dirs "$ROOT/build" --skip-dirs "$ROOT/.idea" \
    --skip-dirs "$ROOT/.code-audit-results" \
    --format json --output "$OUT/trivy.json" "$ROOT"
}

MODE="${1:-all}"
case "$MODE" in
  all)
    scan_semgrep
    scan_detekt
    scan_gitleaks
    scan_trivy
    ;;
  semgrep) scan_semgrep ;;
  detekt|kotlin) scan_detekt ;;
  gitleaks|secrets) scan_gitleaks ;;
  trivy|dependencies) scan_trivy ;;
  *)
    echo "Usage: audit [all|semgrep|detekt|kotlin|gitleaks|secrets|trivy|dependencies]" >&2
    exit 2
    ;;
esac

echo
echo "Reports: $OUT"
echo "Scanner exit codes are recorded in $OUT/summary.txt. Some tools return non-zero when findings exist."
