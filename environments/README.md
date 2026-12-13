# Environments & Package Boundaries

| Component | Path | Responsibility |
|---|---|---|
| Data Reporting | `environments/data-reporting/platform_reporting` | Domain tasks (`T01–T14`), hidden goals, RSL adapter, CLI (`rslbench`, `research_eval`) |
| Security Core | `packages/security/rsl_security` | Domain-agnostic capabilities, IFC lattice, permits, approvals, Ed25519 audit |
| Experiment Harness | `packages/experiments/rsl_experiments` | Parallel generations (`GenerationPool`), campaign metrics, suite aggregation |

## Isolation Rules

- Shared packages (`rsl-security`, `rsl-experiments`) never import any environment, FastAPI, or Inspect.
- Environments never import each other; each environment owns its own `pyproject.toml` and `uv.lock`, referencing local shared packages via `[tool.uv.sources]`.
- Adding a new environment under `environments/<name>` only requires implementing a domain adapter to `rsl_security` and an executable `scripts/run_research_eval.sh` entrypoint (auto-discovered by `./scripts/run_eval.sh` and `./scripts/check.sh`).
