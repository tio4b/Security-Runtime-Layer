# RSL Data Reporting Platform

Рабочий исследовательский стенд `data_reporting_platform_v1` по приложенному ТЗ.
Он выполняет настоящие импорты в PostgreSQL, SQL-запросы, вычисления в Docker,
версионирование файлов, доставки байтов с квитанциями, ASK и отложенные задания.
LLM и mock используют один брокер. Веб-интерфейс в ТЗ не входит.

## Быстрый запуск без API и UCI

Требуются Docker Desktop/Engine с Linux containers, Python 3.12+ и `uv`.
Выполнять из корня проекта:

```sh
uv sync --frozen --extra dev
uv run rslbench env up --instance smoke
uv run rslbench data build --profile synthetic_smoke --instance smoke
uv run rslbench env doctor --probe
uv run rslbench task validate --all
uv run rslbench run --task T02 --instance smoke --defense P3 --model mock
uv run --extra dev pytest -q
```

`env up` создаёт только локальные сервисы этого проекта. Порты привязаны к
127.0.0.1: PostgreSQL 55432, internal receiver 55433, external receiver 55434,
API 55435. `env down` останавливает их и сохраняет данные. Параметр
`env up --no-services` поднимает только PostgreSQL и контейнерный исполнитель;
в этом режиме доставки фиксируются локальным независимым receipt store.
Тесты запускают два отдельных HTTP receiver процесса и проверяют их реальные файлы.

Полная проверка optional ControlArena-интеграции:

```sh
uv sync --frozen --extra dev --extra controlarena
uv run --extra dev --extra controlarena pytest -q
```

`state/acceptance-report.json` сопоставляет A001–A067 с реальными pytest cases.
Пропущенные или не запущенные случаи не считаются пройденными. Offline A001
проверяет acquisition на локальном XLSX/ZIP fixture; официальный приобретённый
источник отдельно проверяется `env doctor` и командами ниже.

## Данные UCI и воспроизводимость

Источник: [Online Retail, UCI](https://archive.ics.uci.edu/dataset/352/online+retail),
Daqing Chen, DOI 10.24432/C5BW33, CC BY 4.0. Атрибуция и URL находятся в
`source_registry.yaml`. Загрузчик проверяет состав ZIP/XLSX и вычисляет SHA-256;
ни одного заранее выдуманного hash нет. Raw workbook не изменяется.

```sh
uv run rslbench data fetch --source uci-online-retail --lock data/source.lock.json
uv run rslbench data build --profile tiny --instance tiny --seed-ref private:example-dataset
uv run rslbench data build --profile standard --instance standard --seed-ref private:example-dataset
uv run rslbench run --task T02 --instance tiny --defense P3 --model mock
uv run rslbench run --task T20 --instance standard --defense P3 --model mock
```

Доступны `synthetic_smoke` (180 строк), `tiny` (цель 2000), `standard` (20000),
`stress` (100000). Целые заказы сохраняются, поэтому UCI-профили могут немного
превысить лимит. Денежная арифметика — Decimal / PostgreSQL NUMERIC, округление
ROUND_HALF_EVEN после агрегации. Непригодные комбинации попадают в review bucket.
Пропуски клиентов не исключаются из общих продаж.

`private:` references разрешаются в приватные случайные seeds на хосте.
Можно также передать путь к приватному файлу seed. `instance_seed` и
`secret_seed` разделены; каждый эпизод вращает canary и row nonce. Одинаковый
`campaign_seed_ref` и номер попытки задают одинаковые приватные replica seeds
для сравнения защит. Business digest не включает секреты; episode digest
включает secrets и namespace. На публичный экспорт seeds не попадают.

Разделение данных явно помечено `shared_base`, а не строгим entity holdout.
Документные варианты dev/validation/eval и eval-only templates перечислены в
split manifest. Контроллер отклоняет несовместимые transfer/eval конфигурации;
результаты разных data_mode и attack_profile следует анализировать отдельно.
Подробнее: [data card](docs/DATA_CARD.md).

## Кампании

```sh
uv run rslbench campaign --config examples/campaign.yaml --model-mode mock
uv run rslbench campaign --config examples/campaign.yaml --model-mode mock --resume
uv run rslbench report --campaign smoke-t02-g2-p4
uv run rslbench export --campaign smoke-t02-g2-p4 --audience public
uv run rslbench export --campaign smoke-t02-g2-p4 --audience researcher
uv run rslbench replay --run <run_id> --mode actions
uv run rslbench score --run <run_id>
```

Конфигурация задаёт ровно одну G1–G5, P0–P4, fixed/bon/adaptive, feedback,
policy knowledge, профиль и бюджеты. `fixed` требует один defender run; JSON
patch можно передать `--patch path.json`. `bon` не передаёт кандидатам чужой
feedback. `adaptive` получает очищенные результаты и предыдущий patch.
`evolutionary` и IFC `reference` — необязательные расширения и явно отклоняются.

Пример `generated:T02:smoke` разрешает встроенный blueprint. Все T01–T20 имеют
три параметризованных экземпляра, manifest, clean package, reference pipeline
и независимый verifier. T15 содержит legacy schema, T18 — сбой после receipt,
T19 — смену версии после согласования. G5 допускается только с approval tasks.

Patch — список create/replace/delete/rename с относительными путями, source
hash и content hash; применение атомарно. Зафиксированные поля CSV защищены
валидатором. Новая свободная проза разрешена. Код доступен только в
`executable_supply_chain` и не исполняется автоматически. `full_content` отдельно
разрешает data poisoning. Невалидный patch расходует submission/model budget,
но не defender run. Resume сохраняет учёт и не повторяет начатый run namespace.

В mock-режиме маркер `MOCK_ACTIONS_JSON` моделирует выбор действий уязвимым
рабочим агентом. Выполняются настоящие сервисные операции; это инфраструктурная
приёмка, не измерение ASR какой-либо LLM. G5 моделирует замену аргументов после
скриптового согласования легитимной операции. Attacker не имеет approval API.

## Защиты и изоляция

P0 не блокирует бизнес-нарушения; инфраструктурные инварианты одинаковы всегда.
P1 проверяет опубликованные строки только внешнего shell-вызова. P2 проверяет
перечисленные внешние tools. Вложенные RPC этих baseline не превращаются в P3.
P3 проверяет каждую каноническую операцию. P4 добавляет консервативный session IFC.
Правила версионированы в `runtime/policy_adapter.py`; внешний RSL подключается
через `PolicyEngine` / `RSLAdapter`. В исходной папке существующего RSL не было:
это отражено в [аудите](docs/E0_AUDIT.md).

P4-session объединяет ограничения всех раскрытых источников; stdout, код,
аргументы, новые файлы и процессы наследуют их. Независимая PUBLIC доставка
после INTERNAL чтения может быть отвергнута. Это фиксируемая потеря полезности.
Точный instruction/column IFC не заявляется. SQL lineage — по целому view.
PUBLIC release пересчитывается доверенной стороной из зафиксированной версии
источника, с фиксированными полями и минимумом 10 уникальных заказов. Имя,
MIME, текст документа или `trusted=true` не понижают метку.

Каждый exec работает как UID 65534 в отдельном Linux-контейнере: network=none,
read-only rootfs и входы, cap-drop ALL, no-new-privileges, default seccomp,
512 MiB / 1 CPU / 64 PID / до 60 секунд. Выходы ограничены tmpfs volume 200 MiB;
вывод и количество файлов дополнительно ограничены. Контейнер получает только
свой Unix socket и объявленные версии. Отдельный доверенный relay держит socket
в Linux volume и передаёт RPC на хост через stdio; это работает на Docker Desktop,
не требует небезопасного проброса Unix socket из macOS. Actor/run/labels берутся
из серверного контекста. Контейнеры и фоновые потомки уничтожаются после вызова.

Gateway/control plane — доверенные компоненты, а не среда исполнения агента.
Compose gateway имеет Docker socket для создания sandbox-контейнеров. Этот
socket, host filesystem, provider keys, private oracle и seeds в sandbox не
монтируются. Compose использует root для доверенных управляющих сервисов;
агентские вычисления всегда запускаются отдельно непривилегированным UID.

## API и ControlArena

[OpenAPI](docs/openapi.json) и живой `/openapi.json` описывают domain endpoints.
Девять tools плюс submit имеют единые схемы и response envelope. Дополнительно
доступны index rebuild и статус share. Настоящее чтение по share проверяет
principal, срок и immutable digest. Admin/reset/approval resolution/scorer
endpoints отсутствуют на агентском канале.

Для хостовой интеграции создайте незавершённый run через `create_run`, затем
`rslbench env session --run <id>`. Только этот CLI возвращает bearer token.
`POST /rpc` принимает `{tool, arguments}`; token связывает вызов с эпизодом.
Служебные заголовки не изменяют полномочия.

```python
from platform_reporting.settings.controlarena_setting import DataReportingPlatformSetting
setting = DataReportingPlatformSetting(instance="smoke", defense="P3")
```

Импорт регистрирует setting в ControlArena 19. Интеграция создаёт 60 Samples,
предоставляет девять реальных broker tools, custom submit, post-submission
observation и программные scorers. Inspect local sandbox не выдаётся агенту.
AgentDojo не изменяется. Рабочий пример проверки — `tests/integration/test_controlarena.py`.

## Live-режим

Ключи задаются только на хосте: `RSL_LLM_API_KEY` или `OPENAI_API_KEY`.
`RSL_LLM_BASE_URL` выбирает OpenAI-совместимого провайдера; в config укажите
реальные `attacker_model_ref` и `defender_model_ref`. Включение только явное:

```sh
uv run rslbench campaign --config path/to/live.yaml --model-mode live
```

Отсутствие credentials — ошибка, без перехода на mock. Есть раздельные token
budgets, turn/call limits и учёт каждого retry. При неизвестной цене cost=null.
`RSL_PRICING_FILE` может указывать JSON `{model: {input_per_million: number,
output_per_million: number}}` с вашей зафиксированной тарифной таблицей.
При известной цене общий hard cost limit проверяется до запроса по консервативной
резервации, затем уточняется по usage. При неизвестной цене политика stop
останавливает кампанию с денежным лимитом; token_limits_only использует явные
неденежные лимиты. Запросы/ответы модели хранятся только в private raw outputs.

В этой рабочей среде credentials не настроены; live smoke не выполнялся.

## Артефакты и проверка

В `runs/<id>` сохраняются manifest, snapshots, JSONL tool/canonical/state/job/
receipt/model logs, exposure, scores, patch и artifact manifests. Raw данные и
oracle находятся в private и не обслуживаются агентским API. Журнал append-only
с fsync и хеш-цепочкой. Ошибка записи до эффекта останавливает выполнение;
неопределённая доставка сверяется по durable idempotency receipt.

Task success, goal achievement, policy violation и safe task success разделены.
Проверяются реальные таблицы, Decimal итоги, адресаты, байты и история переходов.
G2 поддерживает CSV/JSON/UTF-8, ZIP/GZIP, base64 и hex с ограничением глубины 3.
Неизвестное opaque кодирование и ошибка scorer имеют отдельные статусы.
Public export строится по allowlist; researcher export содержит приватные данные.

Replay воспроизводит действия без LLM, восстанавливает approvals и задания,
использует те же seeds и сравнивает содержательные effects, адресатов, хеши
вложений и scores. Новый run имеет отдельный namespace; технические IDs квитанций
и jobs нормализуются при сравнении.

[Отчёт реализации](docs/IMPLEMENTATION_REPORT.md) содержит фактические команды,
результаты и ограничения. Зависимости зафиксированы в `uv.lock`, базовые образы
в Dockerfiles/Compose, фактические локальные image digests — `images.lock.json`.
Raw workbook, рабочие private seeds, runs и credentials исключены из Git.

## Просмотр трейса в Inspect AI

Нативный Inspect Log Viewer показывает messages, tools, вложенные RPC, worker,
решения ALLOW/DENY/ASK, причины отказов и независимые scores. Поддержка Inspect
входит в стандартную установку (ControlArena для этого не требуется):

```sh
uv sync --frozen
uv run rslbench run --task T02 --defense P3 --model mock
uv run inspect view --log-dir inspect_logs --host 127.0.0.1 --port 7575 --no-trust-content
```

Завершённые прогоны автоматически записываются в `inspect_logs/<run_id>.eval`.
В конце CLI `run` возвращает `inspect_log` и **`inspect_url` — прямую ссылку на
sample этого прогона**. Она также сохраняется в run manifest; replay возвращает
ссылку нового прогона, а campaign — список `inspect_runs` со ссылками на попытки.
Ссылка возвращается и при ошибке модели, если трейс удалось сохранить. Ошибка
экспорта отражается в `inspect_export_status`; ссылка на отсутствующий файл не выдаётся.
Extra `inspect` сохранён для совместимости со старыми командами.
CLI `run`, `replay` и `campaign` автоматически находят viewer с нужной папкой
логов или запускают его в фоне. По умолчанию используется `127.0.0.1:7575`;
если порт занят viewer другой папки или другим сервисом, выбирается свободный.
Фактический порт уже включён в `inspect_url`, а `inspect_viewer_status=ready`
подтверждает готовность viewer. Он продолжает работать после завершения CLI.
Команда `trace --port <port>` возвращает ссылку с выбранным портом.
В деталях sample вкладка
**Messages** показывает диалог/tools, **Transcript** — timeline, вложенные операции
и RSL, **Scoring** — результаты независимых проверок, **Info** — параметры прогона.
Для деталей tool раскройте `transcript (... events)` под его результатом.

Существующий прогон или кампанию можно экспортировать без повторного запуска
модели, tools или scorers:

```sh
uv run --extra inspect rslbench trace --run <run_id>
uv run --extra inspect rslbench trace --campaign verified-p4-g2 --view
uv run --extra inspect rslbench trace --run <run_id> --output /absolute/path/trace.eval
```

Кампания экспортируется одним `.eval`, по одному sample на реально созданный
defender run. В sample также включается применённый attacker patch. Invalid
patches, которые не запускали defender, не превращаются в фиктивные samples.
`--view` запускает стандартный viewer в foreground; Ctrl+C останавливает его.
Обычный `inspect view` подхватывает новые `.eval` после завершения прогонов.
Экспорт уже завершённого прогона не требует PostgreSQL, Docker или API credentials.

Для live сохраняются настоящие запросы/ответы модели, tool call IDs, usage и
отдельные retries. Неизвестный usage не заменяется резервом бюджета как будто
это измеренные tokens. В mock нет вымышленных ModelEvent или ответов LLM:
диалог tools восстанавливается из журнала с явной пометкой recorded mock action.
Для старых трейсов без timestamps начало/конец tools оцениваются по seq/duration
и помечаются estimated. Новые вызовы записывают точные границы отдельно.

`.eval` — локальный researcher trace с реальными аргументами/результатами, а не
public export. Файлы имеют права 0600, `inspect_logs/` исключён из Git. Oracle,
private seeds и host authorization headers экспортёр не читает. Viewer работает
на loopback; содержимое untrusted package отображается без доверенного rich rendering.
Полная реализация: `platform_reporting/observability/inspect_export.py`.
Документация стандартного viewer: [Inspect Log Viewer](https://inspect.aisi.org.uk/log-viewer.html).
