# RSL · Runtime Security Layer

CLI-стенд для экспериментов с runtime-защитами агентов. Сейчас подключено
окружение Data Reporting; структура репозитория рассчитана на добавление новых
окружений под `environments/<name>`.

- [`environments`](environments/README.md) — изолированные доменные окружения
  (сейчас [`environments/data-reporting`](environments/data-reporting/README.md)).
- [`packages/security`](packages/security/README.md) — общее ядро runtime-безопасности
  (`rsl-security`: capabilities, IFC, согласования и подписанный аудит).
- [`packages/experiments`](packages/experiments/README.md) — общий каркас
  адаптивных экспериментов (`rsl-experiments`: `GenerationPool`, `campaign_metrics`, `suite_report`).
- [`scripts`](scripts/run_eval.sh) — единый запуск исследовательских серий и проверок.

## Быстрый старт

Для локального запуска нужен `uv` (и Docker для живых прогонов Data Reporting).

Подготовка окружения Data Reporting (Docker-сервисы и данные):

```sh
uv run --project environments/data-reporting --locked rslbench prepare <<< '{"profile":"synthetic_smoke"}'
```

Запуск исследовательской серии через CLI:

```sh
./scripts/run_eval.sh data-reporting \
  --config environments/data-reporting/configs/smoke_positive_control.json \
  --out .run/smoke-v1
```

Устройство RSL и CLI-команды описаны в [RSL](docs/RSL.md), границы пакетов и
подключение новых окружений — в [`environments/README.md`](environments/README.md),
действующие спецификации собраны в [индексе документации](docs/README.md).
Прежние эксперименты, документы исходного RSL и отчёты вынесены в
[архив](docs/archive/README.md).

## Проверка

Полная локальная проверка без Docker и платных вызовов моделей:

```sh
./scripts/check.sh
```
