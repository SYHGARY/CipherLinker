#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec .venv/bin/python -m securechat connect \
  --ca certs/bob/ca.crt --cert certs/bob/bob.crt \
  --key certs/bob/bob.key --peer-cert certs/bob/alice.crt \
  --history history/bob.db "$@"
