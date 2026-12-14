#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec .venv/bin/python -m securechat listen \
  --ca certs/alice/ca.crt --cert certs/alice/alice.crt \
  --key certs/alice/alice.key --peer-cert certs/alice/bob.crt \
  --history history/alice.db "$@"
