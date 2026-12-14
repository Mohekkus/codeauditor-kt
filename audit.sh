#!/usr/bin/env bash
set -euo pipefail
exec /opt/audit-venv/bin/python /opt/audit/audit.py "$@"