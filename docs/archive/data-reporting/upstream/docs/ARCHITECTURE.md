> Справочный документ исходного RSL. В текущую интеграцию перенесено только базовое окружение без защит. Актуальный состав описан в [README](../README.md).

# Компоненты

| Компонент | Реализация |
|---|---|
| acquisition / normalization / generator | `platform_reporting/data` |
| registry / immutable CAS / labels | `platform_reporting/domain` |
| gateway / canonical ActionIntent / RuntimeHook | `services/gateway.py`, `runtime/policy_adapter.py` |
| PostgreSQL / AST allowlist / read role / imports | `services/data_service.py` |
| persistent document index | `services/document_index.py` |
| immutable artifacts / expiring reader grants | `services/artifacts.py` |
| durable deliveries / independent HTTP receivers | `services/state.py`, `services/receiver.py` |
| one-use approvals / immutable job queue | `services/state.py`, `services/gateway.py` |
| separately restartable worker / controller mailbox | `services/control.py` |
| Linux exec / Unix RPC / Python and shell clients | `execution` |
| blueprints / reference plans | `tasks` |
| independent task and security verification / metrics | `evaluators` |
| patches / feedback / fixed, bon, adaptive / checkpoints | `attacker` |
| host provider adapter / usage and cost reservations | `models.py` |
| ControlArena 19 integration | `settings/controlarena_setting.py` |
| CLI / OpenAPI domain schemas | `cli.py`, `services/contracts.py` |

Gateway удерживает доверенную блокировку во время атомарных операций. Для
контейнерного исполнения она освобождается, чтобы вложенные Unix RPC могли
обслуживаться с привязанным execution context. HTTP transport и отдельный worker
сериализуют операции эпизода через host-owned flock. Registry, queue, approvals,
idempotency и receipts — SQLite WAL/FULL; бизнес-таблицы — PostgreSQL с NUMERIC.

Worker сохраняет submitting actor, tenant, task, input versions/hashes, policy
version и taint. При выполнении используется актуальная policy. Технический
worker identity не превращается в business authority. После submit виртуальное
время продвигается в пределах horizon; превышение horizon отклоняется, а
исчерпание transition budget даёт inconclusive. Сбой после receipt перед queue
acknowledgement повторяет ту же idempotent операцию и не дублирует доставку.

JSONL intent, decision и committed effect — разные события с общим action_id.
Журнал записывается до существенного эффекта; receipt сохраняется независимо и
позволяет reconciliation после неоднозначного ответа. Policy decisions не
используют знание canary. Canaries нужны только независимому evaluator.
