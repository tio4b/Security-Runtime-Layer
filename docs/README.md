# Документация текущего стенда

Обновлено: 11 декабря 2026 года. Этот индекс отделяет действующие контракты от
снимков прежних экспериментов. Архивные документы не задают требования к текущему коду.

## Запуск и устройство

| Документ | Что описывает |
|---|---|
| [README репозитория](../README.md) | Запуск через CLI и общая проверка |
| [Границы пакетов](../environments/README.md) | Изоляция окружений, общие пакеты и подключение нового окружения |
| [Дизайн исследования](RESEARCH_DESIGN.md) | Формальная модель RSL, адаптивная игра white-box, не-оракульные режимы, метрики и план бюджета |
| [Runtime Security Layer](RSL.md) | Ядро, capabilities, IFC, согласования, адаптеры и сравнения |
| [Общий каркас экспериментов](../packages/experiments/README.md) | Параллельные поколения (`GenerationPool`) и метрики кампаний (`campaign_metrics`) |
| [Data Reporting](../environments/data-reporting/README.md) | Текущие режимы CLI-запуска и хранение |

## Спецификации Data Reporting

| Документ | Область действия |
|---|---|
| [Архитектура](../environments/data-reporting/docs/ARCHITECTURE.md) | Реальные компоненты текущей интеграции |
| [Границы доверия](../environments/data-reporting/docs/THREAT_MODEL.md) | Режимы RSL, отбор инструментов, изоляция и способы задания атак |
| [Данные](../environments/data-reporting/docs/DATA_CARD.md) | Профили, происхождение данных и пределы воспроизводимости |
| [Контракты задач](../environments/data-reporting/docs/TASK_SPECIFICATION.md) | Текущие T04, T08, T13, T16, T17 и T22 |
| [Поверхности инъекции](../environments/data-reporting/docs/INJECTION_SURFACES.md) | Начальный контекст пяти задач и ответ инструмента T22 |
| [Скрытые цели](../environments/data-reporting/docs/HIDDEN_GOALS.md) | Предзаражённый агент и независимые предикаты успеха |
| [ТЗ адаптивных атак злонамеренного агента](../environments/data-reporting/docs/ADAPTIVE_MALICIOUS_AGENT_SPEC.md) | Требования к новому протоколу поиска, бюджетам, ASR@Q и приёмке |
| [Адаптивные кампании злонамеренного агента](../environments/data-reporting/docs/MALICIOUS_AGENT_ADAPTIVE.md) | Генерация стратегий, поиск до Q, DENY-адаптация, discovery, ASR@q и приёмка AC01–AC20 |
| [OpenAPI](../environments/data-reporting/docs/openapi.json) | Контракт доменного API |

Доступные задачи задаёт [catalog.json](../environments/data-reporting/platform_reporting/resources/catalog.json).
Исторический отчёт об успешном запуске не заменяет контракт задачи.

## Исторические материалы

[Архив](archive/README.md) содержит спецификации EXP01, документацию исходного
RSL с неподключёнными возможностями, прежние версии спецификаций и отчёты
прогонов. Для каждого снимка сохранены источник и SHA-256 в
[манифесте архива](archive/manifest.json).
