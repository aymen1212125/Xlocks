#!/usr/bin/env bash
# Native setup for Linux, WSL and Raspberry Pi OS. Run as your normal user (no sudo).
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
  echo "Python 3.12+ is required (mitmproxy needs it). Set PYTHON=/path/to/python3.12" >&2
  exit 1
fi
if ! "$PYTHON" -c 'import venv, ensurepip' 2>/dev/null; then
  echo "Missing venv support. On Ubuntu/Debian run: sudo apt install python3-venv" >&2
  exit 1
fi

"$PYTHON" -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[proxy,dev]"

if [[ "${1:-}" == "--with-images" ]]; then
  # CPU-only torch (the default PyPI build pulls gigabytes of GPU libraries)
  .venv/bin/pip install torch torchvision --index-url https://download.pytorch.org/whl/cpu
  .venv/bin/pip install -e ".[images]"
fi

.venv/bin/xlocks update-lists || echo "Some lists failed to download; retry with: .venv/bin/xlocks update-lists"

cat <<'MSG'

Setup complete. Next:
  source .venv/bin/activate
  make test
  xlocks start -d
  xlocks dashboard-url
MSG
