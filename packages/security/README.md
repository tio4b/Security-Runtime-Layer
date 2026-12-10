# Runtime Security Layer

`rsl-security` — общее ядро авторизации и information-flow control. Пакет не
импортирует окружения, веб-приложение, Inspect или ControlArena. Зависимость
`cryptography` используется для Ed25519; собственная криптография не реализуется.

## Контракты

- `ActionIntent` содержит субъект, технического исполнителя, run/task/tenant,
  каноническую операцию, неизменяемые ресурсы, параметры, адресата и метку контекста.
- `Capability` ограничивает операции, ресурсы, получателей, поля, значения,
  срок, аудиторию и число использований. Выдача — доверенная административная операция.
- `Label` объединяет confidentiality, integrity, tenant и пересечение readers.
- `Policy` выбирает сравниваемую конфигурацию. `Engine` возвращает ALLOW, ASK или DENY.
- `Authority` хранит полномочия, отзыв, квоты, согласования, permits, attestations,
  opaque handles и аудит в SQLite WAL/FULL. Ключ находится рядом с БД с правами 0600.

Адаптер формирует метаданные из реестра и аутентифицированного контекста. Поля
модельного JSON не могут становиться субъектом, метками или полномочиями.

## Использование

```python
import time
from rsl_security import ActionIntent, Authority, Capability, Engine, Policy

policy = Policy("capabilities_ifc")
authority = Authority("private/security.sqlite", policy.fingerprint)
authority.issue(Capability(
    grant_id="task-grant", subject="agent", run_id="run-1", tenant="alpha",
    operations=("resource.read",), expires_at=time.time() + 300,
))
action = ActionIntent("action-1", "run-1", "task-1", "agent", "alpha", "resource.read")
decision = Engine(policy, authority).evaluate(action)
permit = authority.permit(action, decision)
authority.claim(permit, action)
# Исполнитель выполняет только проверенную операцию; для отдельного запуска:
authority.begin_execution(permit["nonce"], action)
authority.close()
```

Для ASK сначала создаётся `request_approval(action)`. Отдельный доверенный канал
вызывает `resolve(..., approver=...)`. Исполнение атомарно погашает согласование
вместе с permit и квотами. Согласование не отменяет DENY.

## Делегирование и исполнение

`issue(child)` проверяет сужение родительских ограничений. При исполнении
проверяются отзыв и срок всей цепочки; расходуется также квота предков.
`claim` одноразов даже между процессами. `begin_execution` повторно проверяет
подпись, привязку и отзыв непосредственно перед стартом исполнителя.

Отдельный источник удостоверенных фактов передаётся через `facts` в `Engine`.
Эти факты должны вычислять доверенные адаптеры. Callback `workflow` проверяет
доменные контракты; callback `risk` может только ужесточать решение.

## Аудит

`audit_records()` и `checkpoint()` дают журнал и подписанную контрольную точку.
Для независимой проверки используется `rsl_security.audit.verify`. Публичный
ключ должен приходить из доверенного манифеста прогона, а не только из
проверяемого журнала. Удаление хвоста выявляется относительно контрольной точки.
Подпись удостоверяет журнал; истинность бизнес-результата проверяется отдельно.

## Проверки

Из корня репозитория:

```sh
uv run --project environments/data-reporting --locked python -m unittest discover -s packages/security/tests -v
```

Архитектура, адаптеры, режимы, CLI и ограничения описаны в [спецификации](../../docs/RSL.md).
