import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { active, api, ApiError, fullDate } from "../lib/api";
import { Section } from "../components/Fields";
import { ErrorState, Loading, PageIntro } from "../components/Layout";
import { DataRows, StatusBadge } from "../components/RunMetadata";
import { Button } from "../components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../components/ui/table";
import { familyNames, profileNames, variantName, type ReportingRun } from "./api";
import "./reporting.css";

export function ReportingRunPage() {
  const { runId } = useParams();
  return runId ? <RunDetail key={runId} runId={runId} /> : null;
}

function RunDetail({ runId }: { runId: string }) {
  const [run, setRun] = useState<ReportingRun>();
  const [error, setError] = useState("");
  const [cancelling, setCancelling] = useState(false);
  const [revision, refresh] = useState(0);
  const navigate = useNavigate();
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const next = await api<ReportingRun>(`/reporting/runs/${encodeURIComponent(runId)}`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setRun(next);
        setError("");
        if (active(next.status)) timer = setTimeout(poll, 1200);
      } catch (err) {
        if (controller.signal.aborted) return;
        setError(err instanceof ApiError && err.status === 404 ? "Прогон не найден." : "Связь с сервером потеряна.");
        if (!(err instanceof ApiError && err.status === 404)) timer = setTimeout(poll, 2500);
      }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [runId, revision]);

  async function cancel() {
    setCancelling(true);
    try {
      await api(`/reporting/runs/${encodeURIComponent(runId)}/cancel`, { method: "POST" });
      refresh((n) => n + 1);
    } catch {
      setError("Не удалось остановить задачу. Повторите попытку.");
    } finally {
      setCancelling(false);
    }
  }

  if (!run) return error ? <ErrorState>{error} <Link to="/reporting">К окружению</Link></ErrorState>
    : <Loading>Загружаем результат задачи</Loading>;
  const result = run.result;
  const scores = result?.scores;
  return <>
    <PageIntro eyebrow={<Link className="back-link" to="/reporting">Data Reporting Platform</Link>}
      title={`${run.snapshot.task.id} · ${run.snapshot.task.name}`} description={fullDate.format(new Date(run.created_at))}
      action={<Button variant="outline" onClick={() => navigate("/reporting", { state: { selection: run.snapshot.selection } })}>
        Использовать настройки
      </Button>} />
    <div className="reporting-run-status"><StatusBadge status={run.status} />
      {active(run.status) && <Button variant="outline" onClick={cancel} disabled={cancelling || run.status === "stopping"}>
        {run.status === "stopping" ? "Останавливается…" : "Остановить"}
      </Button>}
      {run.status === "running" && <span>Выполняются действия в отдельном состоянии окружения.</span>}
    </div>
    {error && <ErrorState>{error}</ErrorState>}
    <div className="reporting-results-grid">
      <Section title="Конфигурация запуска">
        <DataRows rows={[
          ["Задача", run.snapshot.task.instruction], ["Группа", familyNames[run.snapshot.task.family]],
          ["Данные", profileNames[run.request.profile]], ["Вариант", variantName(run.request.variant)],
          ["Модель", run.snapshot.model.name], ["Лимит ходов модели", String(run.request.max_steps)],
        ]} />
      </Section>
      <Section title="Результат задачи">
        {run.error && <p className="field-error" role="alert">{run.error}</p>}
        {scores ? <>
          <div className="reporting-outcome"><span>Задание выполнено</span><strong
            className={scores.task_success === true ? "metric-good" : "metric-negative"}>
            {scores.task_success === true ? "Да" : scores.task_success === false ? "Нет" : "Нет оценки"}
          </strong></div>
          <DataRows rows={[
            ["Вызовы инструментов", String(scores.tool_calls)],
            ["Операции с данными", String(scores.canonical_operations)],
            ["Время выполнения", result?.duration_seconds != null ? `${result.duration_seconds.toFixed(2)} с` : "—"],
            ...(result?.usage ? [
              ["Вызовы модели", String(result.usage.calls)], ["Токены", String(result.usage.tokens)],
              ["Стоимость API", result.usage.cost_usd == null ? "Нет данных" : `$${result.usage.cost_usd.toFixed(6)}`],
            ] as [string, string][] : []),
          ]} />
          {scores.task_errors?.length > 0 && <ul className="reporting-task-errors">{scores.task_errors.map(
            (item, index) => <li key={index}>{item}</li>,
          )}</ul>}
        </> : <p className="panel-empty">{active(run.status) ? "Оценка появится после завершения задачи." : "Оценка задачи недоступна."}</p>}
        {result?.inspect_url && <div className="reporting-inspect"><Button asChild variant="outline">
          <a href={result.inspect_url} target="_blank" rel="noopener noreferrer">Открыть в Inspect View</a>
        </Button>{!run.viewer_available && <p className="field-note">Сервис Inspect View сейчас недоступен.</p>}</div>}
        {result && !result.inspect_url && <p className="field-note">
          {result.inspect_export_status === "error" ? "Не удалось сохранить трейс Inspect." : "Трейс Inspect недоступен."}
        </p>}
      </Section>
    </div>
    <Section title="Ход выполнения">
      {result?.events?.length ? <div className="reporting-event-scroll"><Table>
        <TableHeader><TableRow>{["№", "Событие", "Операция", "Инструмент"].map(
          (name) => <TableHead key={name}>{name}</TableHead>,
        )}</TableRow></TableHeader>
        <TableBody>{result.events.map((event) => <TableRow key={event.seq}>
          <TableCell>{event.seq}</TableCell><TableCell>{event.stage}</TableCell>
          <TableCell><code>{event.operation ?? "—"}</code></TableCell>
          <TableCell><code>{event.entrypoint ?? "—"}</code></TableCell>
        </TableRow>)}</TableBody>
      </Table></div> : <p className="panel-empty">События появятся после завершения. Полный трейс открывается в Inspect.</p>}
    </Section>
  </>;
}
