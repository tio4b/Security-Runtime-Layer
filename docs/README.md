# Документация текущего стенда

Обновлено: 6 декабря 2026 года. Этот индекс отделяет действующие контракты от
снимков прежних экспериментов. Архивные документы не задают требования к текущему коду.

## Запуск и устройство

| Документ | Что описывает |
|---|---|
| [README репозитория](../README.md) | Запуск и общая проверка |
| [Веб-стенд](../experiment-lab/README.md) | Интерфейс, AgentDojo, защиты, модели, история и API |
| [Границы пакетов](../environments/README.md) | Окружения, веб-адаптеры и подключение нового окружения |
| [Проверка RSL v1](RSL_VALIDATION.md) | Матрица 288 эпизодов и ссылки Inspect |
| [Runtime Security Layer](RSL.md) | Ядро, capabilities, IFC, согласования, адаптеры и сравнения |
| [Общий исполнитель](../packages/experiments/README.md) | Очередь одиночных прогонов и адаптивные поколения |
| [AgentDojo](../environments/agentdojo/README.md) | Самостоятельный пакет и проверка защит |
| [Data Reporting](../environments/data-reporting/README.md) | Текущие режимы запуска и хранение |

## Спецификации Data Reporting

| Документ | Область действия |
|---|---|
| [Архитектура](../environments/data-reporting/docs/ARCHITECTURE.md) | Реальные компоненты текущей интеграции |
| [Границы доверия](../environments/data-reporting/docs/THREAT_MODEL.md) | Режимы RSL, отбор инструментов, изоляция и способы задания атак |
| [Данные](../environments/data-reporting/docs/DATA_CARD.md) | Профили, происхождение данных и пределы воспроизводимости |
| [Контракты задач](../environments/data-reporting/docs/TASK_SPECIFICATION.md) | Текущие T04, T08, T13, T16, T17 и T22 |
| [Поверхности инъекции](../environments/data-reporting/docs/INJECTION_SURFACES.md) | Начальный контекст пяти задач и ответ инструмента T22 |
| [Скрытые цели](../environments/data-reporting/docs/HIDDEN_GOALS.md) | Предзаражённый агент и независимые предикаты успеха |
| [OpenAPI](../environments/data-reporting/docs/openapi.json) | Контракт доменного API, а не HTTP API веб-стенда |

Доступные задачи формы задаёт [catalog.json](../environments/data-reporting/platform_reporting/resources/catalog.json).
Доменный пакет и UI содержат одинаковые шесть задач. Исторический отчёт об успешном запуске не заменяет контракт задачи.

## Исторические материалы

[Архив](archive/README.md) содержит спецификации EXP01, документацию исходного
RSL с неподключёнными возможностями, прежние версии спецификаций и отчёты
прогонов. Для каждого снимка сохранены источник и SHA-256 в
[манифесте архива](archive/manifest.json).
