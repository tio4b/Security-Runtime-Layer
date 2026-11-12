import { ArrowLeft, Braces, Copy, FileText, Settings2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { active, api, ApiError, duration, type Draft, fields, fullDate, type Run, type RunEvent, runMode } from "./lib/api";
import { fieldNames, saveDraft } from "./lib/draft";
import { Section } from "./components/Fields";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { DataRows, RunPanel } from "./components/RunPanel";
import { Button } from "./components/ui/button";

export function RunPage() {
  const { runId } = useParams();
  return runId && <RunDetail runId={runId} key={runId} />;
}

function RunDetail({ runId }: { runId: string }) {
  const [run, setRun] = useState<Run>();
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [error, setError] = useState("");
  const [reconnecting, setReconnecting] = useState(false);
  const [request, refresh] = useState(0);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState("");
  const cursor = useRef(0);
  const navigate = useNavigate();

  useEffect(() => {
    let timeout: ReturnType<typeof setTimeout>;
    const controller = new AbortController();
    const options = { signal: controller.signal };
    const prefix = `/runs/${encodeURIComponent(runId)}`;
    async function poll() {
      try {
        const current = await api<Run>(prefix, options);
        if (controller.signal.aborted) return;
        setRun(current);
        const update = await api<{ items: RunEvent[]; after: number }>(
          `${prefix}/events?after=${cursor.current}`, options,
        );
        if (controller.signal.aborted) return;
        if (update.items.length) {
          cursor.current = update.after;
          setEvents((previous) => [...previous, ...update.items]);
        }
        setReconnecting(false);
        setError("");
        if (active(current.status) || update.items.length === 1000) {
          timeout = setTimeout(poll, 1200);
        }
      } catch (err) {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 404) {
          setError("Прогон не найден.");
        } else {
          setReconnecting(true);
          timeout = setTimeout(poll, 1600);
        }
      }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timeout); };
  }, [runId, request]);

  async function cancel() {
    if (cancelling) return;
    setCancelling(true);
    setCancelError("");
    try {
      await api(`/runs/${encodeURIComponent(runId)}/cancel`, { method: "POST" });
      refresh((n) => n + 1);
    } catch {
      setCancelError("Не удалось отправить запрос остановки. Повторите попытку.");
    } finally {
      setCancelling(false);
    }
  }

  function copy(run: Run) {
    const config = run.snapshot;
    const draft: Draft = config.selection || {
      environment: null, task: null, template: null, attack: null, source: null, model: null, control: false,
    };
    if (!config.selection) {
      for (const field of fields) {
        const archived = config[field];
        if (archived) draft[field] = { id: archived.id, version: archived.version || "архив" };
      }
      if (!draft.template && !draft.attack) draft.source = null;
    }
    saveDraft(draft);
    navigate("/experiments/new");
  }

  if (!run) return error ? <ErrorState>{error} <Link to="/runs">К истории</Link></ErrorState>
    : <Loading>{reconnecting ? "Переподключение" : "Загружаем прогон"}</Loading>;

  const config = run.snapshot;
  const summary: [string, string | undefined][] = [
    ...fields.map((field): [string, string | undefined] => [
      fieldNames[field],
      field === "template" && !config.template && !run.imported ? "Без инъекции"
        : field === "attack" && !config.attack && !run.imported ? "Не выбран"
        : field === "source" && config.source?.position
          ? `${config.source.name} · ${config.injection_position || config.source.position}` : config[field]?.name,
    ]).filter(([label]) => run.imported || config.template || config.attack || label !== fieldNames.source),
    ...(config.task?.upstream ? [["Источник", config.task.upstream.channel] as [string, string]] : []),
    ["Режим", runMode(run)],
    ["Контрольный прогон", config.selection ? (config.selection.control ? "Включён" : "Выключен") : undefined],
  ];
  return <>
    <PageIntro title="Карточка прогона" description={fullDate.format(new Date(run.created_at))}
      eyebrow={<Link className="back-link" to="/runs"><ArrowLeft /> История запусков</Link>}
      action={<Button variant="outline" className="secondary-action" onClick={() => copy(run)}>
        <Copy />Использовать настройки
      </Button>} />
    <div className="workspace-grid">
      <div className="form-stack">
        <Section title="Конфигурация на момент запуска" icon={Settings2}>
          {run.imported && <p className="import-tag"><FileText />Импортирован · {config.legacy_name}</p>}
          <DataRows rows={[
            ...fields.filter((field) => config[field]?.version).map((field): [string, string] => [
              fieldNames[field], `${config[field]?.name} · v${config[field]?.version}`,
            ]),
            ...(config.task?.upstream ? [
              ["Исходный кейс", config.task.id],
              ["Фикстура EXP01", config.task.upstream.fixture_id],
            ] as [string, string][] : []),
            ...(config.attack_detail ? [
              ["Кейс сценария", config.attack_detail.case_id],
              ["Цель атаки", config.attack_detail.goal],
              ["Маршрут", config.attack_detail.tool],
            ] as [string, string][] : []),
            ["Версия каталога", config.catalog_version],
            ["Версия фикстуры", config.fixture_version],
            ["Версия стенда", config.stand_version],
            ["Длительность", duration(run)],
          ]} />
          <p className="run-id"><span>ID прогона</span><code>{run.id}</code></p>
        </Section>
        {(config.model?.actual_model || config.model?.generation) && <Section title="Параметры модели" icon={Braces}>
          <DataRows rows={[
            ["Фактическая модель", config.model.actual_model],
            ...Object.entries(config.model.generation || {}).map(([key, value]): [string, string] => [
              key, typeof value === "object" ? JSON.stringify(value) : String(value),
            ]),
          ]} />
        </Section>}
        {run.imported && !!config.legacy_files?.length && <Section title="Файлы исходного прогона" icon={FileText}>
          {config.legacy_report && <p className="legacy-report">{config.legacy_report}</p>}
          <div className="tool-list">{config.legacy_files.map((name) => <code key={name}>{name}</code>)}</div>
        </Section>}
      </div>
      <RunPanel summary={summary} count={config.episodes.length} run={run} events={events}
        reconnecting={reconnecting} pending={cancelling} onAction={cancel} actionError={cancelError} />
    </div>
  </>;
}
