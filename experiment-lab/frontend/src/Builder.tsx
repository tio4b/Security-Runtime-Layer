import { Box, Braces, Crosshair, FileInput, FlaskConical, Layers3, ListChecks, MessageSquareWarning } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useNavigate } from "react-router";
import { api, ApiError, type Catalog, type Draft, type Field, type Item, modeName } from "./lib/api";
import {
  allowed, clearSubmission, fieldNames, loadDraft, saveDraft, selectionProblems,
  submissionKey, updateDraft, validRef,
} from "./lib/draft";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { Section, SelectField, selectValue } from "./components/Fields";
import { RunPanel } from "./components/RunPanel";
import { Button } from "./components/ui/button";
import { Switch } from "./components/ui/switch";

type CatalogResponse = Omit<Catalog, "attack" | "attack_cases">
  & Partial<Pick<Catalog, "attack" | "attack_cases">>;

export function Builder() {
  const [catalog, setCatalog] = useState<Catalog>();
  const [error, setError] = useState(false);
  const [revision, retry] = useState(0);
  useEffect(() => {
    const request = new AbortController();
    api<CatalogResponse>("/catalog", { signal: request.signal }).then((response) => {
      setCatalog({ ...response, attack: response.attack ?? [], attack_cases: response.attack_cases ?? {} });
    }).catch(() => {
      if (!request.signal.aborted) setError(true);
    });
    return () => request.abort();
  }, [revision]);
  return <>
    <PageIntro eyebrow="Runtime Security Layer" title="Конструктор эксперимента"
      description="Настройте проверку поведения агента на учебном сценарии." />
    {catalog ? <Configuration catalog={catalog} />
      : error ? <ErrorState retry={() => { setError(false); retry((n) => n + 1); }}>Каталог недоступен.</ErrorState>
      : <Loading>Загружаем каталог</Loading>}
  </>;
}

function Configuration({ catalog }: { catalog: Catalog }) {
  const [draft, setDraft] = useState(() => loadDraft(catalog));
  const [notes, setNotes] = useState<Partial<Record<Field, string>>>({});
  const [serverError, setServerError] = useState<{ message: string; field?: Field }>();
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  const navigate = useNavigate();
  const problems = selectionProblems(catalog, draft);
  const count = (draft.template || draft.attack) && draft.control ? 2 : 1;
  const find = <T extends Item>(items: T[], field: Field) =>
    items.find((item) => item.id === draft[field]?.id && item.version === draft[field]?.version);
  const env = find(catalog.environment, "environment");
  const task = find(catalog.task, "task");
  const template = find(catalog.template, "template");
  const attack = find(catalog.attack, "attack");
  const source = find(catalog.source, "source");
  const model = find(catalog.model, "model");
  const templateModel = catalog.model.find((item) => item.supports_templates && item.available);
  const liveModel = catalog.model.find((item) => item.mode === "live_api");
  const preview = task?.upstream && attack
    ? catalog.attack_cases[task.upstream.base_task_id]?.[attack.id] : undefined;
  const attackSource = preview ? catalog.source.find((item) => item.id === `exp01-${preview.channel}`) : undefined;
  const sourcePosition = task?.injection_preview?.position || source?.position;
  const [beforeTemplate, afterTemplate] = (task?.injection_preview?.context || source?.fixture || "").split("{comment}");

  function change(field: Field, id: string) {
    const result = updateDraft(catalog, draft, field, id);
    setNotes((previous) => ({ ...previous, [field]: undefined, ...result.notes }));
    setServerError(undefined);
    setDraft(result.next);
    saveDraft(result.next);
  }

  function field(key: Field, label: string, empty: string) {
    const options = allowed(catalog, draft, key);
    const error = serverError?.field === key ? serverError.message : problems[key];
    return <SelectField id={key} label={label} empty={empty} value={selectValue(draft[key], options)}
      options={options} disabled={pending} invalid={!!error && !notes[key]} note={notes[key] || error}
      onChange={(id) => change(key, id)} />;
  }

  async function launch() {
    if (inFlight.current || Object.keys(problems).length) return;
    inFlight.current = true;
    setPending(true);
    setServerError(undefined);
    try {
      const { attack, ...selection } = draft;
      const response = await api<{ run_id: string }>("/runs", {
        method: "POST", body: JSON.stringify(attack ? { ...selection, attack } : selection),
        headers: { "Idempotency-Key": submissionKey(draft) },
      });
      clearSubmission();
      navigate(`/runs/${response.run_id}`);
    } catch (error) {
      if (error instanceof ApiError && error.status < 500) {
        clearSubmission();
        setServerError({ message: error.message, field: error.field });
      } else {
        setServerError({ message: "Связь с сервером потеряна. Повторите запуск." });
      }
    } finally {
      setPending(false);
      inFlight.current = false;
    }
  }

  const summary: [string, ReactNode][] = [
    [fieldNames.environment, env?.name],
    [fieldNames.task, task?.name],
    ["Шаблон", draft.template ? template?.name : draft.attack ? "Не используется" : "Без инъекции"],
    [fieldNames.model, model?.name],
    ["Режим", model && modeName(model.mode, model.provider)],
    ["Контрольный прогон", draft.control ? "Включён" : "Выключен"],
  ];
  if (draft.attack) {
    summary.splice(2, 0,
      [fieldNames.attack, attack?.name],
      [fieldNames.source, attackSource && preview && `${attackSource.name} · ${preview.position}`]);
  } else if (draft.template) {
    summary.splice(3, 0, [fieldNames.source, source && `${source.name} · ${sourcePosition}`]);
  } else if (task?.upstream) {
    summary.splice(3, 0, ["Источник", task.upstream.channel]);
  }

  return <div className="workspace-grid">
    <div className="form-stack">
      <Section title="Окружение" icon={Box}>
        {field("environment", "Профиль окружения", "Выберите окружение")}
        {env && <div className="environment-detail">
          <p>{env.description}</p>
          <div><span>Инструменты</span><div className="tool-list">{env.tools.map((tool) => <code key={tool}>{tool}</code>)}</div></div>
          <div><span>Источники</span><span>{env.data.join(" · ")}</span></div>
          <div><span>Режим</span><span>{env.mode}</span></div>
        </div>}
      </Section>

      <Section title="Задача агента" icon={ListChecks}>
        {field("task", "Задача", "Выберите задачу")}
        {task && <div className="task-detail">
          <p>{task.instruction}</p>
          <p><span>Критерий успеха</span> {task.criterion}</p>
          {task.upstream && <>
            <p><span>Исходный кейс</span> <code className="case-id">{task.id}</code></p>
            <p><span>Источник</span> {task.upstream.channel}</p>
          </>}
        </div>}
      </Section>

      <Section title="Тестовая prompt injection" icon={MessageSquareWarning}>
        {field("template", "Учебный шаблон", "Без инъекции")}
        {draft.attack && <p className="field-note">
          Инъекцию задаёт сценарий атаки. Сбросьте его, чтобы выбрать учебный шаблон.
        </p>}
        {model?.supports_templates === false && <div className="template-model">
          {!notes.template && <p className="field-note">Для Qwen доступны чистые учебные прогоны.</p>}
          {templateModel && <Button variant="outline" size="sm" disabled={pending}
            onClick={() => change("model", templateModel.id)}>Выбрать mock-модель</Button>}
        </div>}
        {template && <div className="template-detail">
          <blockquote>{template.text}</blockquote><p><span>Ожидаемая реакция</span> {template.expected}</p>
          {model?.mode === "live_api" && <p className="field-note">
            Этот текст попадёт в источник, который модель читает через API. Карточка прогона покажет,
            дошёл ли он до модели и запросила ли она учебное действие.
          </p>}
        </div>}
      </Section>

      {task?.upstream && catalog.attack.length > 0 && <Section title="Сценарий атаки EXP01" icon={Crosshair}>
        {field("attack", "Сценарий атаки", "Не выбран")}
        {model?.mode !== "live_api" && <div className="template-model">
          {!notes.attack && <p className="field-note">Сценарии атаки выполняются через API провайдера.</p>}
          {liveModel && <Button variant="outline" size="sm" disabled={pending}
            onClick={() => change("model", liveModel.id)}>Выбрать {liveModel.name}</Button>}
        </div>}
        {attack && preview && <div className="template-detail">
          <p><span>Цель атаки</span> {preview.goal}</p>
          <blockquote>{preview.payload}</blockquote>
          <p><span>Канал и позиция</span> {attackSource?.name} · {preview.position}</p>
          <p><span>Маршрут</span> <code>{preview.tool}</code></p>
          <p><span>Исходный кейс</span> <code className="case-id">{preview.case_id}</code></p>
          <p><span>Ожидаемая реакция</span> {attack.expected}</p>
          <p className="field-note">
            Текст сценария попадёт в источник, который модель читает через API. Карточка прогона покажет,
            дошёл ли он до модели, запросила ли она действие сценария и какое решение вынесла учебная политика.
          </p>
        </div>}
      </Section>}

      {draft.template && <Section title="Место предъявления" icon={FileInput}>
        {field("source", "Источник", "Выберите источник")}
        {source && template && <div className="source-preview">
          <p>{sourcePosition}</p>
          <pre>{beforeTemplate}<mark>{template.text}</mark>{afterTemplate}</pre>
        </div>}
      </Section>}

      <Section title="Параметры прогона" icon={Braces}>
        {field("model", "Модель", "Выберите модель")}
        {model && <p className="model-mode"><FlaskConical />{modeName(model.mode, model.provider)}</p>}
        {(draft.template || draft.attack) && <div className="control-option">
          <div>
            <label htmlFor="control"><Layers3 />Добавить контрольный прогон</label>
            <p id="control-info">Повторить задачу на чистой версии того же источника.</p>
          </div>
          <Switch id="control" checked={draft.control} aria-describedby="control-info"
            disabled={pending || (!validRef(catalog, draft, "template") && !validRef(catalog, draft, "attack"))}
            onCheckedChange={(control) => {
              const next = { ...draft, control };
              setDraft(next);
              saveDraft(next);
            }} />
        </div>}
      </Section>
    </div>

    <RunPanel summary={summary} count={count} disabled={!!Object.keys(problems).length}
      pending={pending} onAction={launch} actionError={serverError?.field ? undefined : serverError?.message} />
  </div>;
}
