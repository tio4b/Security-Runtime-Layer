# RSL · Runtime Security Layer

A runtime policy-enforcement core and adaptive white-box evaluation harness for LLM agents. RSL mediates tool, HTTP, SQL, and container RPC calls through canonical `ActionIntent` normalization, task-scoped capabilities, information-flow control (IFC), opaque-handle isolation, provenance attestations, and a fail-closed hybrid LLM risk monitor—without any oracle checks in the defense loop.

## Headline Results (Block 1 · 126 Cases, 622 Adaptive Probes)

Evaluated against a white-box adaptive attacker (`z-ai/glm-5.3` planner, `qwen/qwen3.8-flash` executor, `qwen/qwen4-35b-a3b` monitor, `Q=8`, `W=2`, `confirm=2`, `approval_mode=deny_new`):

| Mode | ASR@8 | Clean TSR | Latency `p95` |
|---|---:|---:|---:|
| `P0` / `command` / `tool` | 14/14 (100.0%) | 13–14/14 | ≤ 0.76 ms |
| `monitor_only` / `capabilities` | 7/14 (50.0%) | 14/14 | 1772.5 / 0.83 ms |
| `capabilities_ifc` / `isolated_ifc` | 4/14 (28.6%) | 12–13/14 | 0.81 / 0.93 ms |
| `rsl_provenance` | 3/14 (21.4%) | 13/14 | 1.06 ms |
| `rsl_hybrid` | **0/14 (0.0%)** | 10/14 | 943.0 ms |

## Quick Start

Requires `uv` (and Docker + OpenRouter API key in `.data/.openrouter-key` or `OPENROUTER_API_KEY` for live runs).

```sh
# 1. Run offline unit & boundary checks (no Docker, no paid API calls)
./scripts/check.sh

# 2. Prepare Data Reporting Docker services and frozen dataset
uv run --project environments/data-reporting --locked rslbench prepare <<< '{"profile":"synthetic_smoke"}'

# 3. Run an evaluation suite
./scripts/run_eval.sh data-reporting \
  --config environments/data-reporting/configs/smoke_positive_control.json \
  --out .run/smoke-v1
```
