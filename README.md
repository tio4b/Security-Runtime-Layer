# RSL Lab · Runtime Security Layer

Веб-стенд для экспериментов с runtime-защитами агентов на AgentDojo и Data Reporting.

Код окружений находится в [`environments`](environments/README.md), веб-приложение —
в [`experiment-lab`](experiment-lab/README.md), общая система исполнения одиночных
прогонов и адаптивных поколений — в
[`packages/experiments`](packages/experiments/README.md).

Для запуска нужны Node.js 22.12+ и uv. Запустите скрипт из корня репозитория.

```sh
./experiment-lab/start.sh
```

Откройте [конструктор](http://127.0.0.1:8765/experiments/new). Настройка моделей, запуск экспериментов и проверки описаны в [документации веб-стенда](experiment-lab/README.md).

[Data Reporting Platform](http://127.0.0.1:8765/reporting) подключена отдельным
разделом: задачи с данными, подготовка Docker-сервисов и собственная история.
Доступны восемь режимов защиты, capabilities, IFC, проверка результатов и ручные согласования.
Устройство и экспериментальные команды описаны в [RSL](docs/RSL.md).
Код и зависимости находятся в
[`environments/data-reporting`](environments/data-reporting/README.md);
[границы модулей](environments/README.md) описаны отдельно.

Действующие спецификации собраны в [индексе документации](docs/README.md).
Прежние эксперименты, документы исходного RSL и отчёты вынесены в
[архив](docs/archive/README.md); его материалы не задают текущий контракт стенда.

Полная локальная проверка без Docker и платных вызовов моделей:

```sh
./scripts/check.sh
```
