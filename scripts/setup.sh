#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m securechat --version
printf '\n环境安装完成。下一步：python3 scripts/generate_certs.py\n'
