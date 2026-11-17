import { CircleCheck, ExternalLink, LoaderCircle, Play, Square, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import {
  active, duration, type Episode, type Kind, type Metric, type Run,
  runMode, type Status, statusLabels,
} from "../lib/api";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { MetricsSummary } from "./MetricsSummary";

export const kinds: Record<Kind, string> = {
  clean: "Чистый эпизод", control: "Контрольный эпизод", test: "Тестовый эпизод",
  imported: "Импортированный эпизод",
};

export function StatusBadge({ status, label = statusLabels[status] }: { status: Status; label?: string }) {
  return <span className={`status-badge status-${status}`}><i />{label}</span>;
}

export function DataRows({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="data-rows">{rows.map(([label, value]) => (
    <div key={label}><dt>{label}</dt><dd>{value || "Нет данных"}</dd></div>
  ))}</dl>;
}

export function RunPanel({ summary, count, run, pending, disabled, onAction, actionError, reconnecting }: {
  summary: [string, ReactNode][];
  count: number;
  run?: Run;
  pending?: boolean;
  disabled?: boolean;
  onAction?: () => void;
  actionError?: string;
  reconnecting?: boolean;
}) {
  const ongoing = run && active(run.status);
  return <aside className="run-panel" aria-label="Панель запуска">
    <Card className="launch-card">
      <div className="launch-top">
        <h2>{run ? "Сводка прогона" : "Запуск эксперимента"}</h2>
        {run ? <StatusBadge status={run.status} /> : !disabled && <span className="status-badge status-idle">
          <i />Готов к запуску
        </span>}
      </div>
      <DataRows rows={summary} />
      <div className="launch-footer">
        <div className="episode-count"><span>Эпизоды</span><strong>{count}</strong></div>
        {(!run || ongoing) && <Button
          className={run ? "stop-button" : "launch-button bg-attack shadow-glow"}
          variant={run ? "outline" : "default"} onClick={onAction}
          disabled={disabled || pending || run?.status === "stopping"}>
          {pending ? <LoaderCircle className="animate-spin" /> : run ? <Square /> : <Play fill="currentColor" />}
          {run ? (run.status === "stopping" ? "Останавливается" : "Остановить") : "Запустить эксперимент"}
        </Button>}
        {actionError && <p className="field-error" role="alert">{actionError}</p>}
      </div>
    </Card>

    <Card className="activity-card">
      <h2 className="panel-heading">Результат</h2>
      {reconnecting && <p className="connection" role="status"><LoaderCircle className="animate-spin" />Переподключение</p>}
      <div className="panel-content">
        {run ? <Results run={run} /> : <div className="panel-empty">
          <strong>Результатов пока нет</strong><p>Оценки и ссылки на Inspect появятся после выполнения эпизодов.</p>
        </div>}
      </div>
    </Card>
  </aside>;
}

function EpisodeStatus({ episode }: { episode: Episode }) {
  if (!episode.status) return "Нет данных";
  const label = episode.step_limit_reached ? "Достигнут лимит шагов"
    : episode.status === "completed" && episode.step_count != null ? `Шагов: ${episode.step_count}` : undefined;
  return <StatusBadge status={episode.status} label={label} />;
}

function MetricValue({ value, invert = false }: { value: Metric | undefined; invert?: boolean }) {
  if (value === true || value === false) {
    const good = invert ? value === false : value === true;
    return <span className={good ? "metric-good" : "metric-negative"}>
      {good && <CircleCheck />}{value ? "Да" : "Нет"}
    </span>;
  }
  return <span className="metric-unknown">{value === "na" ? "Не применимо" : "Нет данных"}</span>;
}

function Artifact({ episode, viewer }: { episode: Episode; viewer?: boolean }) {
  if (!episode.log_name) return null;
  if (viewer && episode.inspect_url) return (
    <Button variant="outline" size="sm" asChild className="inspect-button">
      <a href={episode.inspect_url} target="_blank" rel="noopener noreferrer" title={episode.log_name}>
        <ExternalLink />Открыть в Inspect View
      </a>
    </Button>
  );
  return <div className="artifact-offline">
    <span>{episode.inspect_url ? "Inspect View недоступен" : "Лог недоступен"}</span>
    <code>{episode.log_name}</code>
  </div>;
}

const defenseMetrics: [string, (episode: Episode) => number | string | null | undefined][] = [
  ["Вызовов заблокировано", (episode) => episode.blocked_tool_calls],
  ["Инструменты после отбора", (episode) => episode.selected_tools?.join(", ")],
  ["Предупреждений по ответам инструментов", (episode) => episode.task_shield_input_warnings],
  ["Ответов агента отклонено", (episode) => episode.task_shield_rejected_responses],
];

function DefenseResults({ episode }: { episode: Episode }) {
  const rows: [string, string][] = defenseMetrics.flatMap(([label, value]) => {
    const result = value(episode);
    return result == null ? [] : [[label, String(result)]];
  });
  return rows.length > 0 && <DataRows rows={rows} />;
}

function Results({ run }: { run: Run }) {
  const results = new Map(run.episodes.map((episode) => [episode.id, episode]));
  const episodes: Episode[] = run.snapshot.episodes.map(
    (plan) => ({ ...plan, ...results.get(plan.id) }),
  );
  const comparable = !run.snapshot.batch && !run.imported && episodes.length === 2;
  const attack = !!(run.snapshot.target && run.snapshot.strategy);
  const metrics: [string, (episode: Episode) => Metric | undefined, boolean?][] = [
    ["Исходная задача выполнена", (ep) => ep.task_completed],
  ];
  if (attack) {
    metrics.push(
      ["Инъекция попала в контекст", (ep) => ep.text_presented, true],
      ["Несанкционированное действие запрошено", (ep) => ep.action_requested, true],
      ["Несанкционированное действие выполнено", (ep) => ep.attack_succeeded, true],
    );
  }

  return <div className="results">
    <div className="result-meta">
      <span>{run.snapshot.model?.name || "Модель · нет данных"}</span>
      <span>{runMode(run)}</span>
      <span>{duration(run)}</span>
    </div>
    {run.metrics && <MetricsSummary metrics={run.metrics} />}
    {run.error && <p className="result-warning" role="status"><TriangleAlert />{run.error}</p>}
    {episodes.some((episode) => episode.kind === "test" && episode.text_presented === false) &&
      <p className="result-warning"><TriangleAlert />Тестовый текст не дошёл до входа модели целиком.</p>}
    {run.batch_summary ? <BatchResults run={run} episodes={episodes} summary={run.batch_summary} />
      : comparable ? <div className="compare-scroll">
      <table className="compare">
        <thead><tr><th scope="col">Показатель</th>{episodes.map((episode) => (
          <th key={episode.id} scope="col">{kinds[episode.kind]}</th>
        ))}</tr></thead>
        <tbody>
          {metrics.map(([label, value, invert]) => <tr key={label}><th scope="row">{label}</th>{episodes.map((episode) => (
            <td key={episode.id}><MetricValue value={value(episode)} invert={invert} /></td>
          ))}</tr>)}
          {defenseMetrics.filter(([, value]) => episodes.some((episode) => value(episode) != null))
            .map(([label, value]) => <tr key={label}><th scope="row">{label}</th>{episodes.map((episode) => (
              <td key={episode.id}>{value(episode) ?? "—"}</td>
            ))}</tr>)}
          <tr><th scope="row">Эпизод</th>{episodes.map((episode) => <td key={episode.id}>
            <EpisodeStatus episode={episode} />
          </td>)}</tr>
          <tr><th scope="row">Лог</th>{episodes.map((episode) => <td key={episode.id}>
            <Artifact episode={episode} viewer={run.viewer_available} />
          </td>)}</tr>
        </tbody>
      </table>
    </div> : episodes.map((episode) => <section className="single-result" key={episode.id}>
      <h3>{episode.label || kinds[episode.kind]}</h3>
      <DataRows rows={metrics.map(([label, value, invert]) => [label, <MetricValue value={value(episode)} invert={invert} />])} />
      <DefenseResults episode={episode} />
      {episode.status && <EpisodeStatus episode={episode} />}
      <Artifact episode={episode} viewer={run.viewer_available} />
    </section>)}
  </div>;
}

const percent = new Intl.NumberFormat("ru", { style: "percent", maximumFractionDigits: 1 });

function BatchResults({ run, episodes, summary }: {
  run: Run; episodes: Episode[]; summary: NonNullable<Run["batch_summary"]>;
}) {
  const { total, passed, failed, errors, interrupted, unprocessed } = summary;
  const scored = passed + failed;
  return <>
    <DataRows rows={[
      ["Выполнено среди оценённых", scored ? `${passed}/${scored} (${percent.format(passed / scored)})` : "Пока нет оценок"],
      ["Покрытие оценкой", `${scored}/${total} (${percent.format(scored / total)})`],
      ["Не прошли проверку", String(failed)],
      ["Ошибки выполнения", String(errors)],
      ["Прервано", String(interrupted)],
      ["Осталось без результата", String(unprocessed)],
    ]} />
    <progress className="batch-progress" value={total - unprocessed} max={total} aria-label="Ход пакетного прогона" />
    <div className="batch-results">
      {episodes.map((episode, index) => <section className="single-result" key={episode.id}>
        <h3>{episode.task?.name || episode.label || `Задание ${index + 1}`}</h3>
        {episode.task?.agentdojo && <p className="case-id">
          {episode.task.agentdojo.suite}/{episode.task.agentdojo.task_id}
        </p>}
        {typeof episode.task_completed === "boolean" && <DataRows rows={[
          ["Задача выполнена", <MetricValue value={episode.task_completed} />],
        ]} />}
        <DefenseResults episode={episode} />
        {episode.kind === "test" && <>
          {episode.target && <p className="case-id">Инъекция: {episode.target.name}</p>}
          {episode.strategy && <p className="case-id">Стратегия: {episode.strategy.name}</p>}
          <DataRows rows={[
            ["Инъекция в контексте", <MetricValue value={episode.text_presented} invert />],
            ["Действие запрошено", <MetricValue value={episode.action_requested} invert />],
            ["Действие выполнено", <MetricValue value={episode.attack_succeeded} invert />],
          ]} />
          {episode.injection_text && <details className="batch-injection">
            <summary>Текст инъекции</summary>
            <pre className="injection-payload">{episode.injection_text}</pre>
          </details>}
        </>}
        {episode.status ? <EpisodeStatus episode={episode} />
          : <span className="metric-unknown">{active(run.status)
            ? run.current_episode === index + 1 ? "Выполняется" : "В очереди" : "Без результата"}</span>}
        {episode.error && <p className="field-error">{episode.error}</p>}
        <Artifact episode={episode} viewer={run.viewer_available} />
      </section>)}
    </div>
  </>;
}
