# `rsl-security` · Runtime Security Core

Domain-agnostic authorization, information-flow control (IFC), and signed audit kernel. Depends only on `cryptography` (Ed25519) and never imports environments, web frameworks, or Inspect.

## Core Primitives

- `ActionIntent` — canonicalized operation with subject, technical actor, run/task/tenant scope, immutable resource refs, normalized parameters, target recipient, and context label.
- `Capability` — task-scoped grant limiting operations, resource prefixes, recipients, config fields/values, expiry, audience, transactional quotas, and narrowing delegation.
- `Label` — IFC security lattice `(confidentiality, integrity, tenant_scope, allowed_readers)` with join (`⊔`) and `clean_binding` support.
- `Policy` & `Engine` — evaluates the configured ablation mode (`P0` through `rsl_hybrid`) and returns `ALLOW`, `ASK`, or `DENY`.
- `Authority` — SQLite (WAL/FULL) store for capabilities, revocation, atomic cross-process quotas, single-use permits, content-bound approvals, attestations, opaque handles, and signed audit logs.

See [`docs/RSL.md`](../../docs/RSL.md) for the full architecture and ablation modes.
