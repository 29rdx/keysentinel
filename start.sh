#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
if ! .venv/bin/python -c 'import fastapi, uvicorn, pydantic' 2>/dev/null; then
  .venv/bin/python -m pip install -r requirements.txt
fi
PORT="${PORT:-4173}"
export APP_URL="${APP_URL:-http://localhost:$PORT}"
printf '\nKeySentinel standalone\nOpen %s\nAPI docs %s/docs\n\n' "$APP_URL" "$APP_URL"
exec .venv/bin/python launch.py
