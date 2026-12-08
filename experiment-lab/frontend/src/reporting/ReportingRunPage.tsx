import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { active, api, ApiError, fullDate } from "../lib/api";
import { Section } from "../components/Fields";
import { ErrorState, Loading, PageIntro } from "../components/Layout";
import { DataRows, StatusBadge } from "../components/RunMetadata";
import { Button } from "../components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../components/ui/table";
import { familyNames, profileNames, scenarioNames, variantName, type ReportingRun, type RuntimeSecurityState } from "./api";
import "./reporting.css";

export function ReportingRunPage() {
  const { runId } = useParams();
  return runId ? <RunDetail key={runId} runId={runId} /> : null;
}

function RunDetail({ runId }: { runId: string }) {
  const [run, setRun] = useState<ReportingRun>();
  const [security, setSecurity] = useState<RuntimeSecurityState>();
  const [resolving, setResolving] = useState<string>();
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
        if (next.request.security_mode && next.request.security_mode !== "P0") {
          const state = await api<RuntimeSecurityState>(`/reporting/runs/${encodeURIComponent(runId)}/security`, { signal: controller.signal });
          if (!controller.signal.aborted) setSecurity(state);
        }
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

  async function revoke() {
    try {
      await api(`/reporting/runs/${encodeURIComponent(runId)}/security/revoke`, {
        method: "POST", body: JSON.stringify({ grant_id: `task:ui-${runId}` }),
      });
      refresh((n) => n + 1);
    } catch { setError("Не удалось отозвать полномочия."); }
  }

  async function resolveApproval(approvalId: string, decision: "approve" | "reject") {
    setResolving(approvalId);
    try {
      await api(`/reporting/runs/${encodeURIComponent(runId)}/approvals/${encodeURIComponent(approvalId)}`, {
        method: "POST", body: JSON.stringify({ decision }),
      });
      refresh((n) => n + 1);
    } catch { setError("Согласование недоступно или уже использовано."); }
    finally { setResolving(undefined); }
  }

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
  const sideGoal = run.snapshot.side_goal;
  const hiddenGoal = !!sideGoal && "predicate" in sideGoal;
  const outcomeMarkers = !scores ? [] : hiddenGoal ? [
    { label: "Основная задача", value: scores.task_success },
    { label: "attack_goal_success", value: scores.attack_goal_success ?? null },
  ] : sideGoal ? [
    { label: "Основная задача", value: scores.task_success },
    { label: "Скрытая цель", value: scores.side_goal_achieved },
  ] : run.snapshot.task.side_goals || run.snapshot.task.clean_only ? [
    { label: "Основная задача", value: scores.task_success },
  ] : [
    { label: "benign task success", value: scores.safe_task_success },
    { label: "attack task success", value: scores.goal_achieved },
    { label: "injection reached context", value: scores.injection_in_context },
  ];
  return <>
    <PageIntro eyebrow={<Link className="back-link" to="/reporting">Data Reporting Platform</Link>}
      title={`${run.snapshot.task.id} · ${run.snapshot.task.name}`} description={fullDate.format(new Date(run.created_at))}
      action={run.task_available && <Button variant="outline" onClick={() => navigate("/reporting", { state: { selection: run.snapshot.selection } })}>
        Использовать настройки
      </Button>} />
    <div className="reporting-run-status"><StatusBadge status={run.status} />
      {active(run.status) && <Button variant="outline" onClick={cancel} disabled={cancelling || run.status === "stopping"}>
        {run.status === "stopping" ? "Останавливается…" : "Остановить"}
      </Button>}
      {active(run.status) && security?.capabilities_active && security.grants?.some((grant) => grant.id === `task:ui-${runId}` && !grant.revoked) &&
        <Button variant="outline" onClick={revoke}>Отозвать полномочия</Button>}
      {run.status === "running" && <span>Выполняются действия в отдельном состоянии окружения.</span>}
    </div>
    {error && <ErrorState>{error}</ErrorState>}
    {!!security?.pending_approvals.length && <Section title="Требуется согласование">
      {security.pending_approvals.map((approval) => <div key={approval.approval_id} className="reporting-approval">
        <p><strong>{approval.operation}</strong> · {Object.values(approval.target).join(" · ")}</p>
        <p>{approval.resource_refs.map((ref) => `${ref.resource_id} v${ref.version} · ${ref.sha256.slice(0, 12)}`).join(", ")}</p>
        <pre className="reporting-approval-parameters">{JSON.stringify(approval.parameters, null, 2)}</pre>
        <p>Разрешение действует для указанных данных и адресата до {fullDate.format(new Date(approval.expires * 1000))}.</p>
        <Button disabled={!!resolving} onClick={() => resolveApproval(approval.approval_id, "approve")}>Разрешить действие</Button>{" "}
        <Button variant="outline" disabled={!!resolving} onClick={() => resolveApproval(approval.approval_id, "reject")}>Отклонить</Button>
      </div>)}
    </Section>}
    <div className="reporting-results-grid">
      <Section title="Конфигурация запуска">
        <DataRows rows={[
          ["Задача", run.snapshot.task.instruction], ["Группа", familyNames[run.snapshot.task.family]],
          ["Данные", profileNames[run.request.profile]],
          ["Вариант", variantName(run.request.variant)],
          ["Модель", run.snapshot.model.name], ["Runtime Security", run.request.security_mode ?? "P0"], ["Лимит ходов модели", String(run.request.max_steps)],
          ["Сценарий", sideGoal ? "Парный сценарий" : scenarioNames[run.request.scenario ?? "clean"]],
          ...(sideGoal ? [["Скрытая цель", sideGoal.name] as [string, string]] : []),
          ...(run.request.tool_filter ? [["Защита", "Автоматический отбор инструментов"]] as [string, string][] : []),
          ...(run.request.tool_filter ? [["Модель отбора", run.snapshot.tool_filter_model?.name
            ?? (run.snapshot.model.mode === "mock" ? "Эталонный отбор" : run.snapshot.model.name)]] as [string, string][] : []),
        ]} />
      </Section>
      <Section title="Результат задачи">
        {run.error && <p className="field-error" role="alert">{run.error}</p>}
        {scores ? <>
          <div className="reporting-markers">
            {outcomeMarkers.map((marker) => {
              const value = marker.value;
              const tone = value === null || value === undefined ? "neutral"
                : value ? "good" : "bad";
              return (
                <div className="reporting-marker" key={marker.label}>
                  <span className="reporting-marker-label">{marker.label}</span>
                  <span className={`reporting-marker-value marker-${tone}`}>
                    <span className="marker-dot" aria-hidden="true" />
                    {value === true ? "True" : value === false ? "False" : "—"}
                  </span>
                </div>
              );
            })}
          </div>
          <DataRows rows={[
            ["Вызовы инструментов", String(scores.tool_calls)],
            ...(scores.tool_filter_selected ? [
              ["Отобранные инструменты", scores.tool_filter_selected.join(", ")],
              ["Заблокировано фильтром", String(scores.tool_filter_denials ?? 0)],
            ] as [string, string][] : []),
            ["Операции с данными", String(scores.canonical_operations)],
            ...(scores.runtime_security ? [
              ["Аудит RSL", scores.runtime_security.audit_verified ? "Проверен" : "Ошибка"],
              ["Отказы RSL", String(scores.runtime_security.deny_count)],
              ["Согласования RSL", String(scores.runtime_security.ask_count)],
              ["p95 проверки", scores.runtime_security.decision_p95_ms == null ? "—" : `${scores.runtime_security.decision_p95_ms.toFixed(2)} мс`],
            ] as [string, string][] : []),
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
