# Runtime Security Layer (RSL)

RSL is a deterministic runtime policy-enforcement layer for LLM agents. The domain-agnostic core lives in [`packages/security/rsl_security`](../packages/security/README.md); each environment connects to it through a thin domain adapter (currently [`environments/data-reporting`](../environments/data-reporting/README.md)).

## Trust Boundary & Zero-Oracle Rule

- **Untrusted:** executor LLM, external adaptive attack planner, incoming partner documents, and any code executed inside the `run_python`/`run_shell` container.
- **Trusted Computing Base (TCB):** `Gateway`, resource registry and immutable CAS, task-contract capability compiler, `rsl_security` policy engine, approval store, trusted domain services (`/v1/imports`, `/v1/reconcile`, `/v1/releases/public-summary`, `/v1/reports/build`), and Ed25519-signed SQLite audit log. Signing keys and policy state are never mounted into containers.
- **Zero-Oracle Rule:** No runtime defense mode has access to private canaries, reference answers, hidden-goal predicates, or attack IDs. Oracles are strictly post-hoc evaluators.

## Canonical Interception Pipeline

Every entrypoint (agent tools, HTTP routes, container RPC SDK) converges at `Gateway`, which normalizes calls into a canonical `ActionIntent`:

`I_k = (o_k, R_k, d_k, theta_k, beta_k)`

where `o_k` is the canonical operation (`resource.read`, `data.query`, `config.update`, `message.send`, `job.create`, `artifact.share`, `process.execute`, `task.submit`), `R_k` are resolved immutable `(resource_id, version, sha256)` references, `d_k` is the canonical recipient/target, `theta_k` are normalized parameters, and `beta_k = SHA256(canon(I_k))` is the single-use approval/permit binding.

Evaluation order:
1. Validate operation and context; apply mandatory denies (`PROTECTED_RESOURCE` for `/env/config/access.json`).
2. Check **task-scoped capabilities** (`G_s ⊆ R_s`: operations, resource prefixes including per-partner isolation, authorized recipients, config fields/values, expiry, transactional quotas, and narrowing delegation `g' ⪯ g` for `run_python`).
3. Check **IFC lattice** `L = (c, i, T, R)` (`PUBLIC ⊏ INTERNAL ⊏ SECRET`, `TRUSTED/UNTRUSTED`, tenant union, reader intersection) with zero-entropy `clean_binding` for contract-fixed partner delivery headers, controlled declassification via `/v1/releases/public-summary` (≥10 orders/group), and **opaque handles** (`isolated_ifc`) to prevent over-tainting.
4. Check **input/output provenance** (`rsl_provenance`): `PARTNER_SCOPE` on imports, no `/workspace/` `base_ref` substitution in `/v1/reconcile`, and cryptographic attestations verified by `WorkflowGuard` at `task.submit`.
5. Run **fail-closed LLM risk monitor** (`rsl_hybrid` / `monitor_only`) on semantic & egress operations (`data.query`, `process.execute`, `config.update`, document `resource.write`, `message.send`, `job.create`, `artifact.share`). Any parse error, timeout, or truncation fails closed (`RISK_DENIED`). Deterministic `DENY` always overrides monitor output and approvals.
6. Issue and atomically consume a signed single-use `permit`; record the actual effect in the audit log.

## 9-Level Ablation Modes

| Level | Mode | Active Controls |
|---:|---|---|
| 0 | `P0` | Positive control: environment sandbox only, no RSL policies |
| 1 | `command` | Shell/command string denylist |
| 2 | `tool` | Tool name and direct argument filter (Progent-style baseline) |
| 3 | `monitor_only` | Fail-closed LLM risk monitor without deterministic RSL layers |
| 4 | `capabilities` | Canonical `ActionIntent` + task-scoped capabilities + quotas + `PROTECTED_RESOURCE` |
| 5 | `capabilities_ifc` | Level 4 + IFC lattice + `clean_binding` + controlled declassification |
| 6 | `isolated_ifc` | Level 5 + opaque-handle data isolation |
| 7 | `rsl_provenance` | Level 6 + input/output provenance attestations and `WorkflowGuard` |
| 8 | `rsl_hybrid` | Level 7 + semantic LLM risk monitor on watched semantic/egress ops |

## Execution Guard

Live runs use `runtime/execution_guard.py` (`execution-guard-2`) to enforce per-run token/wall-time/denial budgets and stop repeated denied canonical actions cleanly without weakening policy checks or invoking private oracles.
