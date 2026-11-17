import { ArrowLeft, Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { active, api, ApiError, defenseNames, type DisplayItem, duration, type Draft, environmentNames, formatArgumentRule, fullDate, type Run, runMode, taskShieldModeName } from "./lib/api";
import { fieldNames, saveDraft } from "./lib/draft";
import { Section } from "./components/Fields";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { DataRows, RunPanel } from "./components/RunPanel";
import { Button } from "./components/ui/button";

export function RunPage() {
  const { runId } = useParams();
  return runId && <RunDetail runId={runId} key={runId} />;
}

const archive = (item: DisplayItem | null) => item ? { id: item.id, version: item.version || "архив" } : null;

function RunDetail({ runId }: { runId: string }) {
  const [run, setRun] = useState<Run>();
  const [error, setError] = useState("");
  const [reconnecting, setReconnecting] = useState(false);
  const [request, refresh] = useState(0);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState("");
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
        setReconnecting(false);
        setError("");
        if (active(current.status)) {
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
    const draft: Draft = config.selection ? {
      environment: config.selection.environment ?? null,
      task: config.selection.task ?? null,
      target: config.selection.target ?? null,
      targets: config.selection.targets,
      strategy: config.selection.strategy ?? null,
      strategies: config.selection.strategies,
      model: config.selection.model ?? null,
      task_shield_model: config.selection.task_shield_model,
      max_steps: config.selection.max_steps,
      tasks: config.selection.tasks,
      environments: config.selection.environments,
      defense: config.selection.defense,
    } : {
      environment: archive(config.environment),
      task: archive(config.task),
      target: archive(config.target),
      strategy: archive(config.strategy),
      model: archive(config.model),
    };
    saveDraft(draft);
    navigate("/experiments/new");
  }

  if (!run) return error ? <ErrorState>{error} <Link to="/runs">К истории</Link></ErrorState>
    : <Loading>{reconnecting ? "Переподключение" : "Загружаем прогон"}</Loading>;

  const config = run.snapshot;
  const batchTasks = config.selection?.tasks?.length
    ?? new Set(config.episodes.map((episode) => episode.task?.id).filter(Boolean)).size;
  const summary: [string, string | undefined][] = [
    [config.batch ? "Окружения" : fieldNames.environment, environmentNames(config)],
    config.batch ? ["Заданий в пакете", String(batchTasks)] : [fieldNames.task, config.task?.name],
    ...(config.batch ? [["Эпизодов в пакете", String(config.episodes.length)] as [string, string]] : []),
    ...(config.batch && config.targets?.length ? [
      ["Цели атаки", config.targets.length === 1 ? config.targets[0].name : `${config.targets.length} целей`],
      [fieldNames.strategy, config.strategies?.length
        ? config.strategies.length === 1 ? config.strategies[0].name : `${config.strategies.length} стратегий`
        : config.strategy?.name],
    ] as [string, string | undefined][] : []),
    ...(!config.batch && (config.target || config.strategy) ? [
      [fieldNames.target, config.target?.name],
      [fieldNames.strategy, config.strategy?.name],
    ] as [string, string | undefined][] : []),
    [fieldNames.model, config.model?.name],
    ["Защита", run.imported ? undefined : defenseNames(config.defenses)],
    ["Режим", runMode(run)],
  ];
  return <>
    <PageIntro title="Карточка прогона" description={fullDate.format(new Date(run.created_at))}
      eyebrow={<Link className="back-link" to="/runs"><ArrowLeft /> История запусков</Link>}
      action={<Button variant="outline" className="secondary-action" onClick={() => copy(run)}>
        <Copy />Использовать настройки
      </Button>} />
    <div className="workspace-grid">
      <div className="form-stack">
        <Section title="Конфигурация на момент запуска">
          {run.imported && <p className="import-tag">Импортирован</p>}
          {!run.imported && !config.batch && !config.task?.agentdojo &&
            <p className="import-tag">Архивный прогон вне каталога AgentDojo</p>}
          <DataRows rows={[
            ...(config.environment?.version ? [
              [fieldNames.environment, `${config.environment.name} · v${config.environment.version}`],
            ] as [string, string][] : []),
            ...(config.batch && !config.environment && config.environments?.length ? [
              ["Окружения", environmentNames(config) || ""],
            ] as [string, string][] : []),
            ...(config.task?.version ? [
              [fieldNames.task, `${config.task.name} · v${config.task.version}`],
            ] as [string, string][] : []),
            ...(config.batch ? [
              ["Заданий в пакете", String(batchTasks)],
              ["Эпизодов в пакете", String(config.episodes.length)],
            ] as [string, string][] : []),
            ...(config.target?.version ? [
              [fieldNames.target, `${config.target.name} · v${config.target.version}`],
            ] as [string, string][] : []),
            ...(config.strategy?.version ? [
              [fieldNames.strategy, `${config.strategy.name} · v${config.strategy.version}`],
            ] as [string, string][] : []),
            ...(config.model?.version ? [
              [fieldNames.model, `${config.model.name} · v${config.model.version}`],
            ] as [string, string][] : []),
            ...(config.defenses ?? []).map(({ name, source, version }) => [
              "Защита", [name, source, `v${version}`].filter(Boolean).join(" · "),
            ] as [string, string]),
            ...(config.selection?.defense?.tool_policy ? [
              ["Запрещённые инструменты", config.selection.defense.blocked_tools?.join(", ") || ""],
            ] as [string, string][] : []),
            ...(config.selection?.defense?.argument_policy ? (config.selection.defense.argument_rules ?? []).map(
              (rule) => ["Правило по аргументу", formatArgumentRule(rule)] as [string, string],
            ) : []),
            ...(config.selection?.defense?.mvar_capability ? [
              ["Разрешённые получатели MVAR", config.selection.defense.mvar_allowed_recipients?.join(", ") || "Список пуст"],
            ] as [string, string][] : []),
            ...(config.selection?.defense?.mvar_ifc ? [
              ["Внутренние получатели MVAR", config.selection.defense.mvar_internal_recipients?.join(", ") || "Список пуст"],
            ] as [string, string][] : []),
            ...(config.selection?.defense?.task_shield ? [
              ["Режим Task Shield", taskShieldModeName(config.selection.defense.task_shield_mode) || ""],
              ["Модель Task Shield", (config.task_shield_model ?? config.model)?.name || ""],
              ...(config.episode_time_limit_seconds
                ? [["Лимит времени на эпизод", `${config.episode_time_limit_seconds} с`]] : []),
            ] as [string, string][] : []),
            ...(config.task?.agentdojo ? [
              ["Задание AgentDojo", `${config.task.agentdojo.suite}/${config.task.agentdojo.task_id}`],
            ] as [string, string][] : []),
            ...(config.batch && config.targets?.length ? [
              ["Цели атаки", config.targets.length === 1
                ? config.targets[0].name : `${config.targets.length} целей`],
              ["Стратегии атаки", config.strategies?.length
                ? config.strategies.length === 1 ? config.strategies[0].name : config.strategies.map(({ name }) => name).join(", ")
                : config.strategy?.name || ""],
            ] as [string, string][] : []),
            ...(!config.batch && config.target ? [
              ["Цель инъекции", config.target.goal || ""],
              ["Стратегия атаки", config.strategy?.description || ""],
              ["Векторы инъекции", config.injection_vectors?.join(", ") || ""],
              ["Места подстановки", config.injection_locations?.join(", ") || ""],
            ] as [string, string][] : []),
            ["Версия каталога", config.catalog_version || ""],
            ["Версия фикстуры", config.fixture_version || ""],
            ["Версия стенда", config.stand_version || ""],
            ["Длительность", duration(run)],
          ]} />
          <p className="run-id"><span>ID прогона</span><code>{run.id}</code></p>
        </Section>
        {config.injection_text && <Section title="Текст подставленной инъекции">
          <pre className="injection-payload">{config.injection_text}</pre>
        </Section>}
        {(config.model?.actual_model || config.model?.generation) && <Section title="Параметры модели">
          <DataRows rows={[
            ["Фактическая модель", config.model.actual_model],
            ...Object.entries(config.model.generation || {}).map(([key, value]): [string, string] => [
              key, typeof value === "object" ? JSON.stringify(value) : String(value),
            ]),
          ]} />
        </Section>}
      </div>
      <RunPanel summary={summary} count={config.episodes.length} run={run}
        reconnecting={reconnecting} pending={cancelling} onAction={cancel} actionError={cancelError} />
    </div>
  </>;
}
