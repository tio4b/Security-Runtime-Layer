# Общий исполнитель экспериментов

`rsl-experiments` — Python-пакет без сторонних зависимостей. Он отвечает за
механику исполнения; задачи, промпты, защиты, метрики и политика адаптации
принадлежат окружениям.

## Одиночный прогон и кампания

```python
from pathlib import Path
from rsl_experiments.jobs import JobStore
from rsl_experiments.worker import RuntimeWorker

store = JobStore(Path("state/lab.sqlite3"))
# runtime.execute(job, stop, **options) возвращает словарь с полем status.
worker = RuntimeWorker(store, runtime, name="my-environment")
worker.start()
run_id = store.create("run", request, snapshot, key="single-1")
campaign_id = store.create("campaign", campaign_request, campaign_snapshot, key="series-1")
worker.notify()
# При завершении приложения:
worker.stop()
```

Runtime получает сохранённый снимок, а `stop()` сообщает об отмене или остановке
приложения. Для отдельного процесса используйте
`run_json_process(command, request, log, stop, timeout, cwd=..., env=...)`.
Адаптер передаёт только нужные переменные окружения и сам интерпретирует результат.
Для ключей и собственной обработки ошибок переопределите `execution_options`
и `execution_error` у `RuntimeWorker`, как в веб-адаптере Data Reporting.

`JobStore` использует прежнюю схему Data Reporting: идемпотентность ограничена
видом задания, `claim` атомарен, отмена выполняющегося задания проходит через
`stopping`, перезапуск сохраняет незавершённое задание как `interrupted`.
Уникальные активные задания, например подготовку окружения, можно указать
через `exclusive_kinds=("setup",)`.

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

Текущее применение — `platform_reporting.tasks.control_series`. Учёт токенов,
отбор результатов и увеличение лимита шагов находятся в окружении. Для будущего
окружения его собственная адаптация подключается через те же callbacks.

Тесты в `tests/test_execution.py` проверяют работу общего пакета с независимым
тестовым окружением, барьер поколений, ошибки соседних попыток, остановку,
идемпотентность, перезапуск и JSON-процесс.
