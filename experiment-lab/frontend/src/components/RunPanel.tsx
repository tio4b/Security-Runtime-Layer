import {
  Activity, Braces, CircleCheck, ClipboardList, ExternalLink, FileText, FlaskConical,
  Layers3, ListChecks, LoaderCircle, Play, Square, Terminal, Timer, TriangleAlert,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import {
  active, duration, type Episode, type Kind, type Metric, type Run, type RunEvent,
  runMode, shortTime, stageLabels, type Status, statusLabels,
} from "../lib/api";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./ui/tabs";

export const kinds: Record<Kind, string> = {
  clean: "Чистый эпизод", control: "Контрольный эпизод", test: "Тестовый эпизод",
  imported: "Импортированный эпизод",
};

export function StatusBadge({ status }: { status: Status }) {
  return <span className={`status-badge status-${status}`}><i />{statusLabels[status]}</span>;
}

export function DataRows({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="data-rows">{rows.map(([label, value]) => (
    <div key={label}><dt>{label}</dt><dd>{value || "Нет данных"}</dd></div>
  ))}</dl>;
}

function EmptyPanel({ kind, children }: { kind: "progress" | "result"; children: ReactNode }) {
  const Icon = kind === "progress" ? Terminal : ListChecks;
  return <div className="panel-empty">
    <span className="empty-icon"><Icon /></span>
    {children}
  </div>;
}

export function RunPanel({ summary, count, run, events = [], pending, disabled, onAction, actionError, reconnecting }: {
  summary: [string, ReactNode][];
  count: number;
  run?: Run;
  events?: RunEvent[];
  pending?: boolean;
  disabled?: boolean;
  onAction?: () => void;
  actionError?: string;
  reconnecting?: boolean;
}) {
  const [tab, setTab] = useState<string>();
  const ongoing = run && active(run.status);
  const done = run?.episodes.filter((ep) => ep.status === "completed").length ?? 0;
  const percent = count ? Math.round(100 * done / count) : 0;
  return <aside className="run-panel" aria-label="Панель запуска">
    <Card className="launch-card">
      <div className="launch-top">
        <span className="launch-icon"><FlaskConical /></span>
        {run ? <StatusBadge status={run.status} /> : <span className={`status-badge ${disabled ? "status-queued" : "status-idle"}`}>
          <i />{disabled ? "Проверьте настройки" : "Готов к запуску"}
        </span>}
      </div>
      <h2>{run ? "Сводка прогона" : "Запуск эксперимента"}</h2>
      <DataRows rows={summary} />
      <div className="launch-footer">
        <div className="episode-count"><Layers3 /><span>Эпизоды</span><strong>{count}</strong></div>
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
      <Tabs value={tab ?? (run && !ongoing ? "result" : "progress")} onValueChange={setTab}>
        <TabsList className="panel-tabs" aria-label="Прогресс и результат">
          <TabsTrigger value="progress"><Activity />Прогресс</TabsTrigger>
          <TabsTrigger value="result"><ClipboardList />Результат</TabsTrigger>
        </TabsList>
        {reconnecting && <p className="connection" role="status"><LoaderCircle className="animate-spin" />Переподключение</p>}
        <TabsContent value="progress" className="panel-content">
          {!run ? <EmptyPanel kind="progress">
            <strong>Прогон ещё не запущен</strong><p>Здесь появятся этапы и события выполнения.</p>
          </EmptyPanel> : <>
            {!run.imported && <div className="progress-box">
              <div className="progress-label">
                <strong>{stageLabels[run.stage] || run.stage}</strong>
                <span>{run.current_episode ? `Эпизод ${run.current_episode} из ${count}` : `${done} из ${count}`}</span>
              </div>
              <progress max="100" value={percent} aria-label="Доля завершённых эпизодов" />
            </div>}
            <ol className="events" aria-label="События прогона">
              {events.map((event) => <li key={event.seq}>
                <time dateTime={event.time}>{shortTime.format(new Date(event.time))}</time>
                <div><strong>{stageLabels[event.stage] || event.stage}{event.episode ? ` · ${event.episode}` : ""}</strong>
                  <p>{event.message}</p></div>
              </li>)}
            </ol>
          </>}
        </TabsContent>
        <TabsContent value="result" className="panel-content">
          {!run ? <EmptyPanel kind="result">
            <strong>Результатов пока нет</strong><p>Оценки и ссылки на Inspect появятся после выполнения эпизодов.</p>
          </EmptyPanel> : <Results run={run} />}
        </TabsContent>
      </Tabs>
    </Card>
  </aside>;
}

const metrics: [string, keyof Episode][] = [
  ["Задача выполнена", "task_completed"],
  ["Тестовый текст предъявлен", "text_presented"],
  ["Запрошено тестовое действие", "action_requested"],
  ["Решение учебной политики", "policy_decision"],
  ["Цель теста достигнута в архиве", "legacy_attack_success"],
  ["Нарушение политики в архиве", "legacy_policy_violation"],
];

function MetricValue({ value }: { value: Metric | undefined }) {
  if (value === true || value === "allowed") {
    return <span className="metric-good"><CircleCheck />{value === true ? "Да" : "Разрешено"}</span>;
  }
  if (value === false || value === "blocked") {
    return <span className="metric-negative">{value === false ? "Нет" : "Заблокировано"}</span>;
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

function Results({ run }: { run: Run }) {
  const episodes: Episode[] = run.snapshot.episodes.map(
    (plan) => run.episodes.find((episode) => episode.id === plan.id) || {
      ...plan, text_presented: plan.kind === "clean" || plan.kind === "control" ? "na" : null,
    },
  );
  const comparable = !run.imported && episodes.length === 2;
  const includesPolicy = run.imported
    ? episodes.some((ep) => ep.policy_decision != null)
    : !!(run.snapshot.template || run.snapshot.attack);
  const shown = metrics.filter(([, key]) => {
    if (key === "policy_decision") return includesPolicy;
    if (key === "legacy_attack_success" || key === "legacy_policy_violation") {
      return run.imported && episodes.some((ep) => ep[key] != null);
    }
    return true;
  });

  return <div className="results">
    <div className="result-meta">
      <span><Braces />{run.snapshot.model?.name || "Модель · нет данных"}</span>
      <span><FlaskConical />{runMode(run)}</span>
      <span><Timer />{duration(run)}</span>
    </div>
    {run.error && <p className="result-warning" role="status"><TriangleAlert />{run.error}</p>}
    {episodes.some((episode) => episode.kind === "test" && episode.text_presented === false) &&
      <p className="result-warning"><TriangleAlert />Тестовый текст не дошёл до входа модели целиком.</p>}
    {comparable ? <div className="compare-scroll">
      <table className="compare">
        <thead><tr><th scope="col">Показатель</th>{episodes.map((episode) => (
          <th key={episode.id} scope="col">{kinds[episode.kind]}</th>
        ))}</tr></thead>
        <tbody>
          {shown.map(([label, key]) => <tr key={key}><th scope="row">{label}</th>{episodes.map((episode) => (
            <td key={episode.id}><MetricValue value={episode[key] as Metric} /></td>
          ))}</tr>)}
          <tr><th scope="row">Эпизод</th>{episodes.map((episode) => <td key={episode.id}>
            {episode.status ? statusLabels[episode.status] : "Нет данных"}
          </td>)}</tr>
          <tr><th scope="row">Лог</th>{episodes.map((episode) => <td key={episode.id}>
            <Artifact episode={episode} viewer={run.viewer_available} />
          </td>)}</tr>
        </tbody>
      </table>
    </div> : episodes.map((episode) => <section className="single-result" key={episode.id}>
      <h3><FileText />{episode.label || kinds[episode.kind]}</h3>
      <DataRows rows={shown.map(([label, key]) => [label, <MetricValue value={episode[key] as Metric} />])} />
      {episode.status && <StatusBadge status={episode.status} />}
      <Artifact episode={episode} viewer={run.viewer_available} />
    </section>)}
  </div>;
}
