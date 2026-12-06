# Архитектура текущей интеграции

Обновлено: 6 декабря 2026 года. Область: пакет `platform_reporting`, веб-адаптер
Data Reporting и общий исполнитель. [Исходная архитектура RSL](../../../docs/archive/data-reporting/upstream/docs/ARCHITECTURE.md)
сохранена отдельно и не описывает реализованный набор защит.

## Компоненты

| Компонент | Текущая реализация |
|---|---|
| Каталог формы и параметры запуска | `resources/catalog.json`, `rsl_web/reporting/catalog.py`, `routes.py` |
| История и очередь | `rsl_web/reporting/storage.py` поверх `rsl_experiments.jobs.JobStore` |
| Фоновое исполнение и остановка | `rsl_web/reporting/worker.py` поверх `RuntimeWorker` |
| Нативный JSON-процесс | `rsl_web/reporting/runtime.py`, `platform_reporting/ui_bridge.py` |
| Параллельные поколения | `rsl_experiments.generations.GenerationPool` |
| Контрольные серии и изменение лимита ходов | `tasks/control_series.py` |
| Задачи, форматы отчётов и расчёты | `tasks/blueprints.py`, `report_contracts.py`, `data_contracts.py` |
| Скрытые цели и синтетические маркеры | `resources/hidden_goals.json`, `tasks/hidden_goals.py`, `control_goals.py` |
| Фиксированные входные документы и curated payload | `tasks/input_documents.py`, `resources/attacks.json`, `attacker/injections.py` |
| Реестр ресурсов, версии и метки | `domain/resources.py`, `domain/labels.py` |
| Брокер и доменный API | `services/gateway.py`, `contracts.py`, `api.py` |
| SQL, документы, артефакты, квитанции и jobs | `services/data_service.py`, `document_index.py`, `artifacts.py`, `state.py`, `receiver.py`, `control.py` |
| Контейнерные вычисления и RPC | `execution/` |
| Модель, бюджеты и отбор инструментов | `models.py`, `tools/filter.py` |
| Оценка и Inspect | `evaluators/`, `observability/` |

## Путь задания

Веб-адаптер валидирует запрос, сохраняет снимок моделей и ставит задание в
собственную SQLite-очередь. Исполнитель запускает `platform_reporting.ui_bridge`
через отдельный Python из окружения Data Reporting. Ключ передаётся только
нужному хостовому процессу. Веб-процесс не импортирует `platform_reporting`.

Доменный пакет и UI ограничены задачами T04, T08, T13, T16, T17 и T22.

Одиночный прогон создаёт отдельное состояние ресурсов и PostgreSQL schema.
Брокер исполняет реальные операции, а независимые оценщики читают их результаты.
Трасса экспортируется в Inspect; веб-адаптер копирует допустимый `.eval` в общий
каталог просмотра и сохраняет результат в истории Data Reporting.

Контрольная серия повторяет тот же одиночный исполнитель. Попытки внутри
поколения параллельны; следующее поколение готовится после всех результатов
предыдущего. Политика изменения лимита, токены и отбор результатов принадлежат
Data Reporting, а механика планирования — общему пакету.

## Границы

P0 пропускает бизнес-операции. P1–P4 и исходная интеграция ControlArena не
подключены. Отбор инструментов — отдельная действующая возможность брокера,
которая ограничивает имена доступных инструментов, но не включает P1–P4.

Оба окружения сохраняют свои версии Inspect и независимые lock-файлы. Пути
хранения, Docker-порты и запуск перечислены в [README](../README.md), а контракт
общего исполнителя — в [его документации](../../../packages/experiments/README.md).
