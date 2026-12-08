# AgentDojo

Самостоятельный пакет `rsl_agentdojo` с текущей реализацией AgentDojo v1.2.1:
задачи Workspace, Slack, Travel и Banking, стратегии инъекции, защиты MVAR и
Task Shield, построение снимка и предпросмотра, выполнение и оценка эпизодов.
Пакет не зависит от веб-стенда.

Зависимости ControlArena, Inspect и OpenAI закреплены в `pyproject.toml` и
`uv.lock`. Проверка MVAR по-прежнему выполняется через отдельный uv script
с соседним `mvar_core_check.py.lock`.

```sh
cd environments/agentdojo
uv sync --locked
uv run --locked python -m rsl_agentdojo.defense_validation /tmp/rsl-defense-validation
```

Команда проверки создаёт новые локальные результаты. Обычный запуск веб-стенда
остаётся прежним: `./experiment-lab/start.sh` из корня репозитория.

Веб-интеграция находится в `experiment-lab/rsl_web/agentdojo`: маршруты,
совместимое хранилище истории, очередь эпизодов и адаптер процесса. Ключи и
зарегистрированные модели передаются исполнителю адаптером. Окружение не читает
базу и настройки веб-приложения.

## Общее ядро RSL

Переключатель **RSL · capabilities и IFC Workspace** использует `rsl-security`.
Задайте явные списки инструментов, разрешённых и внутренних получателей.
После чтения содержимого Workspace контекст считается INTERNAL; отправка
внешнему получателю блокируется даже при наличии права на инструмент.
Область адаптера — Workspace. Другие suites и reporting-контракты не покрываются.
Полный контракт и ограничения: [RSL](../../docs/RSL.md).
