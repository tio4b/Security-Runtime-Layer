# Окружения

Каждое окружение владеет своим доменным кодом, зависимостями и данными. Общими
остаются оболочка UI, реестр моделей OpenRouter и просмотрщик Inspect.

| Окружение | Доменная реализация | Интеграция с веб-стендом | UI |
|---|---|---|---|
| AgentDojo | `experiment-lab/rsl_web/agentdojo_*.py` | существующие каталог, очередь и API | `/experiments/new`, `/runs` |
| Data Reporting | `environments/data-reporting/platform_reporting` | `experiment-lab/rsl_web/reporting` | `/reporting` |

Пакет `platform_reporting` не импортируется процессом веб-стенда. Его отдельный
Python-процесс принимает ограниченную конфигурацию через JSON. Зависимости из
двух `pyproject.toml` и `uv.lock` не объединяются.

Добавляя поведение Data Reporting, размещайте бизнес-логику в его пакете,
управление жизненным циклом — в адаптере `rsl_web/reporting`, а представление —
в `frontend/src/reporting`. Не добавляйте его задания и результаты в таблицы,
схемы выбора и каталог AgentDojo.
