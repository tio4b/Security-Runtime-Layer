# Документация исходного RSL · архив

Эта папка сохраняет справочные снимки исходного проекта `ChatGPT/RSL`:
[README](README.md), [архитектуру](docs/ARCHITECTURE.md),
[границы доверия](docs/THREAT_MODEL.md), [data card](docs/DATA_CARD.md)
и три неиспользуемых спецификационных файла в `platform_reporting/schemas`.

Описанные в них защиты P1–P4, режимы fixed/bon/evolutionary, прежние команды
`rslbench env`, `campaign`, `replay`, `export` и интеграция ControlArena не являются
интерфейсом текущей копии. Матрица A001–A067 не является отчётом прохождения
текущих тестов. Объявленные исходным проектом eval splits и результаты acquisition
не переносятся автоматически на экземпляры данных текущего стенда.

Схемы `scenario.schema.json` и `action_intent.schema.json` остались в рабочем
пакете: они используются при валидации сценариев и действий брокера.

Актуальные режимы, порты и проверки: [Data Reporting](../../../../environments/data-reporting/README.md).
