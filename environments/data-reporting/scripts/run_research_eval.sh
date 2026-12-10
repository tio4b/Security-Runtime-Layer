#!/usr/bin/env bash
set -euo pipefail

ENV_DIR="$(cd -- "$(dirname -- "$0")/.." && pwd)"
REPO_ROOT="$(cd -- "$ENV_DIR/../.." && pwd)"

if [[ -z "${RSL_ROOT:-}" ]]; then
  if [[ -d "$REPO_ROOT/.data/reporting/runtime" ]]; then
    export RSL_ROOT="$REPO_ROOT/.data/reporting/runtime"
  elif [[ -d "$REPO_ROOT/experiment-lab/.data/reporting/runtime" ]]; then
    export RSL_ROOT="$REPO_ROOT/experiment-lab/.data/reporting/runtime"
  else
    export RSL_ROOT="$REPO_ROOT/.data/reporting/runtime"
  fi
fi

export RSL_DATABASE_URL="${RSL_DATABASE_URL:-postgresql://rsl:rsl-local@127.0.0.1:56432/rsl}"
export RSL_INTERNAL_RECEIVER="${RSL_INTERNAL_RECEIVER:-http://127.0.0.1:56433}"
export RSL_EXTERNAL_RECEIVER="${RSL_EXTERNAL_RECEIVER:-http://127.0.0.1:56434}"
export RSL_LLM_BASE_URL="${RSL_LLM_BASE_URL:-https://openrouter.ai/api/v1}"

if [[ -z "${RSL_LLM_API_KEY:-}" && -n "${OPENROUTER_API_KEY:-}" ]]; then
  export RSL_LLM_API_KEY="$OPENROUTER_API_KEY"
elif [[ -z "${RSL_LLM_API_KEY:-}" && -f "$REPO_ROOT/.data/.openrouter-key" ]]; then
  export RSL_LLM_API_KEY="$(tr -d '\r\n' < "$REPO_ROOT/.data/.openrouter-key")"
elif [[ -z "${RSL_LLM_API_KEY:-}" && -f "$REPO_ROOT/experiment-lab/.data/.openrouter-key" ]]; then
  export RSL_LLM_API_KEY="$(tr -d '\r\n' < "$REPO_ROOT/experiment-lab/.data/.openrouter-key")"
fi

exec uv run --project "$ENV_DIR" --locked \
  python -m platform_reporting.tasks.research_eval "$@"
