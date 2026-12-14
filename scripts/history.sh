#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" != alice && "${1:-}" != bob ]]; then
  printf '用法: bash scripts/history.sh alice|bob [--limit 0] [--json]\n' >&2
  exit 2
fi
who="$1"
shift
exec .venv/bin/python -m securechat history --history "history/$who.db" "$@"
