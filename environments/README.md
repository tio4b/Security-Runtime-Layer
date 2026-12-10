# Окружения и границы пакетов

| Часть | Реализация | Назначение |
|---|---|---|
| Data Reporting | `environments/data-reporting/platform_reporting` | Задачи с SQL, документами, доставками, CLI `rslbench` и `research_eval` |
| Общее ядро безопасности | `packages/security/rsl_security` | Capabilities, IFC, согласования и подписанный аудит |
| Общий каркас экспериментов | `packages/experiments/rsl_experiments` | Параллельные поколения (`GenerationPool`), метрики кампаний (`campaign_metrics`) и отчёты серий (`suite_report`) |

Окружение владеет задачами, фикстурами, атаками, защитами, промптами, оценщиками
и собственными CLI-командами. Окружение не импортирует другие окружения.
Общие пакеты (`rsl-security`, `rsl-experiments`) не импортируют ни одно окружение,
FastAPI или Inspect.

Каждое окружение под `environments/<name>` имеет собственный `pyproject.toml` и
`uv.lock`, поэтому окружения могут использовать разные версии зависимостей (в том
числе разные версии Inspect). Локальные пакеты `rsl-security` и `rsl-experiments`
подключаются через `[tool.uv.sources]`. Подробнее о ядре безопасности —
[архитектура RSL](../docs/RSL.md).

## Добавление нового окружения

1. Создайте каталог `environments/<name>` с пакетом Python (`environments/<name>/<pkg_name>/__init__.py`),
   `pyproject.toml`, `uv.lock`, `tests/` и `README.md`.
2. Подключите общие пакеты в `pyproject.toml`:

   ```toml
   [tool.uv.sources]
   rsl-experiments = { path = "../../packages/experiments", editable = true }
   rsl-security = { path = "../../packages/security", editable = true }
   ```

3. Реализуйте доменный адаптер поверх `rsl-security` (capabilities, IFC, аудит,
   валидаторы результатов) и при необходимости подключите `GenerationPool` и
   `campaign_metrics` из `rsl-experiments` для адаптивных серий.
4. Добавьте раннер `environments/<name>/scripts/run_research_eval.sh` и конфиги
   в `environments/<name>/configs/`, чтобы окружение запускалось через
   `./scripts/run_eval.sh <name> ...`.
5. Не импортируйте код других окружений — границы автоматически проверяются
   тестом `packages/experiments/tests/test_package_boundaries.py` для всех пакетов
   под `environments/*`.
6. `./scripts/check.sh` автоматически запускает `pytest` во всех каталогах
   `environments/*` с `pyproject.toml`.
