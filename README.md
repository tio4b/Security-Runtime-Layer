# Инъектор · Runtime Security Layer

Веб-стенд для экспериментов с runtime-защитами агентов на AgentDojo.

Для запуска нужны Node.js 22.12+ и uv. Запустите скрипт из корня репозитория.

```sh
./experiment-lab/start.sh
```

Откройте [конструктор](http://127.0.0.1:8765/experiments/new). Настройка моделей, запуск экспериментов и проверки описаны в [документации веб-стенда](experiment-lab/README.md).

[Data Reporting Platform](http://127.0.0.1:8765/reporting) подключена отдельным
разделом: задачи с данными, подготовка Docker-сервисов и собственная история.
Защиты для этого окружения пока не реализованы. Код и зависимости находятся в
[`environments/data-reporting`](environments/data-reporting/README.md);
[границы модулей](environments/README.md) описаны отдельно.
