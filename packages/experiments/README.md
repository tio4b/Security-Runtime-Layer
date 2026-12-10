# Общий исполнитель экспериментов

`rsl-experiments` — Python-пакет без сторонних зависимостей. Он отвечает за
механику параллельного исполнения поколений; задачи, промпты, защиты, метрики
и политика адаптации принадлежат окружениям.

## Адаптивные поколения

```python
from rsl_experiments.generations import GenerationPool

with GenerationPool(max_workers=width) as pool:
    pool.generations(
        generation_count,
        stop=stop_event.is_set,
        prepare=prepare_generation,
        execute=execute_attempt,
        on_update=update_progress,
        on_result=save_attempt,
        on_generation=adapt_for_next_generation,
    )
```

- `prepare_generation(number)` возвращает список попыток и готовит контекст
  только по завершённым предыдущим поколениям.
- `execute_attempt(attempt, publish)` выполняется в потоке. Промежуточный
  прогресс отправляется через `publish(kind, value)`.
- `update_progress(attempt, kind, value)` и
  `save_attempt(attempt, future, remaining)` вызываются в потоке координатора.
  Результат или исключение читается через `future.result()`; окружение определяет,
  как сохранить ошибку отдельной попытки и продолжить обработку остальных.
- `adapt_for_next_generation(number, attempts)` вызывается после всех результатов.
  Остановка предотвращает создание следующего поколения; уже начатые попытки
  получают сигнал через переданный им `stop_event` и сохраняют частичные результаты.

Текущее применение — `platform_reporting.tasks.control_series` и
`platform_reporting.tasks.malicious_campaign`. Учёт токенов, отбор результатов и
стратегия адаптации находятся в окружении. Для нового окружения в
`environments/<name>` его собственная адаптация подключается через те же callbacks.

## Метрики адаптивных кампаний

Модуль `rsl_experiments.campaign_metrics` считает ASR@1/4/8/16, бюджет до
первого успеха, соседние прогоны, воспроизводимость, отказы и классы находок
независимо от домена окружения:

```python
from rsl_experiments.campaign_metrics import metrics

summary = metrics(cases, q=max_probes_per_case, protocol="my_adaptive_v1")
```

## Агрегация серий и отчёты

Модуль `rsl_experiments.suite_report` агрегирует несколько кампаний по режимам
защиты и методам поиска (`summarize_campaign`, `aggregate_suite`), считает
Adaptation Gain, positive control и экспортирует `summary.json`, `REPORT.md`,
`summary_modes.csv` и `summary_cases.csv` (`write_outputs`). Классификация
угроз передаётся окружением через `threat_classes`.

## Проверки

Из корня репозитория:

```sh
PYTHONPATH=packages/experiments python3 -m unittest discover -s packages/experiments/tests -v
```

Тесты в `tests/test_execution.py` проверяют барьер поколений, ошибки соседних
попыток, остановку и `campaign_metrics`; `tests/test_package_boundaries.py`
проверяет изоляцию общих пакетов и окружений.
