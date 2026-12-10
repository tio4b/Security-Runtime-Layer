#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"

# 1. Zero-dependency shared experiment harness + package boundary checks
PYTHONPATH="$REPO_ROOT/packages/experiments" \
  python3 -m unittest discover -s "$REPO_ROOT/packages/experiments/tests" -v

# 2. Shared security core (runs using the first environment that provides rsl-security)
SECURITY_CHECKED=0
for env_dir in "$REPO_ROOT"/environments/*/; do
  [[ -f "$env_dir/pyproject.toml" ]] || continue
  if [[ "$SECURITY_CHECKED" -eq 0 ]]; then
    (
      cd -- "$env_dir"
      uv run --locked python -m unittest discover -s "$REPO_ROOT/packages/security/tests" -v
    )
    SECURITY_CHECKED=1
  fi
  (
    cd -- "$env_dir"
    uv run --locked --extra dev pytest -m 'not docker and not source'
  )
done
