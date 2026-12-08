#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"

(
  cd -- "$REPO_ROOT/experiment-lab"
  uv run --locked --python 3.12 python -m unittest discover -s ../packages/experiments/tests -v
  uv run --locked --python 3.12 python -m unittest discover -s ../packages/security/tests -v
  uv run --locked --python 3.12 python -m unittest discover -s tests -v
  npm --prefix frontend ci --no-audit --no-fund
  npm --prefix frontend run build
)
(
  cd -- "$REPO_ROOT/environments/data-reporting"
  uv run --locked --extra dev pytest -m 'not docker and not source'
)
