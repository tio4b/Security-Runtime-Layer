#!/usr/bin/env bash
set -eu
cd -- "$(dirname -- "$0")"
if ! cmp -s frontend/package-lock.json frontend/node_modules/.rsl-package-lock; then
  npm --prefix frontend ci --no-audit --no-fund
  cp frontend/package-lock.json frontend/node_modules/.rsl-package-lock
fi
npm --prefix frontend run build
exec uv run --locked --python 3.12 python -m rsl_web "$@"
