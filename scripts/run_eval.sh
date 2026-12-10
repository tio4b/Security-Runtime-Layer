#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <environment> [args...]" >&2
  echo "Available environments:" >&2
  for env_dir in "$REPO_ROOT"/environments/*/; do
    [[ -f "$env_dir/scripts/run_research_eval.sh" ]] && echo "  - $(basename "$env_dir")" >&2
  done
  exit 2
fi

ENV_NAME="$1"
shift
RUNNER="$REPO_ROOT/environments/$ENV_NAME/scripts/run_research_eval.sh"
if [[ ! -x "$RUNNER" ]]; then
  echo "Unknown environment or missing runner: $RUNNER" >&2
  exit 1
fi

exec "$RUNNER" "$@"
