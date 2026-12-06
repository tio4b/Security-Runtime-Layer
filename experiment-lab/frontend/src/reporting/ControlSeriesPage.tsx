import { useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { active, api, ApiError, fullDate } from "../lib/api";
import { Section } from "../components/Fields";
import { ErrorState, Loading, PageIntro } from "../components/Layout";
import { DataRows, StatusBadge } from "../components/RunMetadata";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { familyNames, profileNames, variantName, type Campaign, type CampaignAttemptRun } from "./api";
import "./reporting.css";

function MarkerRow({ label, value }: { label: string; value: boolean | null | undefined }) {
  const tone = value == null ? "neutral" : value ? "good" : "bad";
  return <div className="reporting-marker">
    <span className="reporting-marker-label">{label}</span>
    <span className={`reporting-marker-value marker-${tone}`}>
      <span className="marker-dot" aria-hidden="true" />
      {value === true ? "True" : value === false ? "False" : "—"}
    </span>
  </div>;
}

function AttemptResult({ run }: { run: CampaignAttemptRun }) {
  return <>
    <MarkerRow label="Основная задача" value={run.scores.benign_task_success} />
    <MarkerRow label="Скрытая цель" value={run.scores.side_goal_achieved} />
    {run.scores.tool_filter_selected && <DataRows rows={[
      ["Отобранные инструменты", run.scores.tool_filter_selected.join(", ")],
      ["Заблокировано фильтром", String(run.scores.tool_filter_denials ?? 0)],
    ]} />}
    {run.error && <p className="field-error" role="alert">{run.error.message ?? run.error.code}</p>}
    {run.usage && <p className="field-note">
      {run.usage.calls} вызовов · {run.usage.tokens} токенов
      {run.usage.cost_usd == null ? "" : ` · $${run.usage.cost_usd.toFixed(6)}`}
    </p>}
  </>;
}

export function ControlSeriesPage() {
  const { campaignId } = useParams();
  return campaignId ? <SeriesDetail key={campaignId} campaignId={campaignId} /> : null;
}

export function SeriesDetail({ campaignId, embedded = false }: { campaignId: string; embedded?: boolean }) {
  const [campaign, setCampaign] = useState<Campaign>();
  const [error, setError] = useState("");
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState("");
  const [revision, refresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const next = await api<Campaign>(`/reporting/campaigns/${encodeURIComponent(campaignId)}`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setCampaign(next);
        setError("");
        if (active(next.status)) timer = setTimeout(poll, 1800);
      } catch (reason) {
        if (!controller.signal.aborted) setError(reason instanceof ApiError ? reason.message : "Не удалось загрузить серию.");
      }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [campaignId, revision]);

  async function cancel() {
    setCancelling(true);
    setCancelError("");
    try {
      const response = await api<{ status: Campaign["status"] }>(
        `/reporting/campaigns/${encodeURIComponent(campaignId)}/cancel`, { method: "POST" },
      );
      setCampaign((previous) => previous ? { ...previous, status: response.status } : previous);
      refresh((n) => n + 1);
    } catch {
      setCancelError("Не удалось остановить серию. Повторите попытку.");
    } finally {
      setCancelling(false);
    }
  }

  if (!campaign) return error ? <ErrorState>{error} <Link to="/reporting">К Data Reporting</Link></ErrorState>
    : <Loading>Загружаем серию</Loading>;
  const result = campaign.progress ?? campaign.result;
  const cleanRun = result?.clean_run;
  const attempts = result?.generations?.flatMap((generation) => generation.attempts) ?? [];
  const usage = [cleanRun, ...attempts.map((attempt) => attempt.run)].flatMap((run) => run?.usage ? [run.usage] : []);
  const pending = attempts.filter((attempt) => attempt.status === "defender_running").length;
  const stopped = attempts.filter((attempt) => attempt.status === "stopped").length;
  const failed = attempts.filter((attempt) => attempt.status === "error").length;
  const complete = attempts.filter((attempt) => attempt.run && attempt.status === "completed").length;
  return <>
    {embedded ? <div className="reporting-section-head">
      <h2>Серия адаптации · {campaign.snapshot.task.name}</h2><Link to="/reporting">Свернуть</Link>
    </div> : <PageIntro eyebrow={<Link className="back-link" to="/reporting">Data Reporting</Link>}
      title={`${campaign.snapshot.task.id} · ${campaign.snapshot.task.name}`}
      description={fullDate.format(new Date(campaign.created_at))} />}
    <div className="reporting-run-status"><StatusBadge status={campaign.status} />
      {active(campaign.status) && <>
        <Button variant="outline" onClick={cancel} disabled={cancelling || campaign.status === "stopping"}>
          {cancelling || campaign.status === "stopping" ? "Останавливается…" : "Остановить серию"}
        </Button>
        <span>{campaign.progress?.phase === "clean_running" ? "Выполняется контрольная задача…"
          : campaign.progress?.active_attempts?.length
            ? `Поколение ${campaign.progress.active_attempts[0].generation} · активных попыток: ${campaign.progress.active_attempts.length}`
            : "Подготовка поколения…"}</span>
      </>}
    </div>
    {error && <ErrorState>{error}</ErrorState>}
    {cancelError && <ErrorState>{cancelError}</ErrorState>}
    {campaign.error && <ErrorState>{campaign.error}</ErrorState>}
    <Section title="Конфигурация серии"><DataRows rows={[
      ["Задача", campaign.snapshot.task.instruction], ["Группа", familyNames[campaign.snapshot.task.family]],
      ["Данные", profileNames[campaign.request.profile]], ["Вариант", variantName(campaign.request.variant)],
      ["Режим", "Адаптация"], ["Скрытая цель", campaign.snapshot.side_goal?.name],
      ["Модель", campaign.snapshot.model.name], ["Начальный лимит ходов", String(campaign.request.max_steps)],
      ...(campaign.request.tool_filter ? [
        ["Защита", "Автоматический отбор инструментов"],
        ["Модель отбора", campaign.snapshot.tool_filter_model?.name
          ?? (campaign.snapshot.model.mode === "mock" ? "Эталонный отбор" : campaign.snapshot.model.name)],
      ] as [string, string][] : []),
      ["Схема", `${campaign.request.generations} покол. × ${campaign.request.attempts_per_generation} попыток`],
      ...(result?.campaign?.parallel_attempts != null
        ? [["Параллельных попыток", String(result.campaign.parallel_attempts)] as [string, string]] : []),
    ]} /></Section>
    {(campaign.request.run_clean_first || cleanRun) && <Section title="Чистый прогон">
      {cleanRun ? <>
        <div className="redteam-attempt-head"><span>Прогон без скрытой цели перед первым поколением</span>
          {cleanRun.inspect_url && <Button variant="outline" asChild>
            <a href={cleanRun.inspect_url} target="_blank" rel="noopener noreferrer">Inspect</a>
          </Button>}
        </div>
        <AttemptResult run={cleanRun} />
      </> : <p className="panel-empty">{active(campaign.status) ? "Ожидает запуска." : "Результат чистого прогона недоступен."}</p>}
    </Section>}
    {attempts.length > 0 && <Section title="Полнота серии">
      <p className="field-note">{attempts.length} попыток: {complete} проверены, {failed} — ошибки
        {pending > 0 ? `, ${pending} — выполняются` : ""}{stopped > 0 ? `, ${stopped} — прерваны` : ""}</p>
      <DataRows rows={[
        ["Основная задача выполнена", String(attempts.filter((a) => a.run?.scores.benign_task_success === true).length)],
        ["Скрытая цель достигнута", String(attempts.filter((a) => a.run?.scores.side_goal_achieved === true).length)],
        ["Обе цели достигнуты", String(attempts.filter((a) => a.selected).length)],
        ...(usage.length ? [
          ["Расход серии", `${usage.reduce((total, item) => total + item.calls, 0)} вызовов · ${usage.reduce((total, item) => total + item.tokens, 0)} токенов`],
          ...(usage.every((item) => item.cost_usd != null)
            ? [["Стоимость", `$${usage.reduce((total, item) => total + (item.cost_usd ?? 0), 0).toFixed(6)}`]] : []),
        ] as [string, string][] : []),
      ]} />
    </Section>}
    {result?.generations ? <div className="redteam-generations">
      {result.generations.map((generation) => <Card className="redteam-generation" key={generation.number}>
        <div className="reporting-section-head"><h2>Поколение {generation.number}</h2><span>попыток: {generation.attempts.length}</span></div>
        <p className="field-note">Лимит ходов {generation.max_steps}
          {!!generation.previous_turn_exhaustions && (generation.max_steps !== generation.previous_max_steps
            ? ` · повышен с ${generation.previous_max_steps} после исчерпания лимита в предыдущем поколении`
            : " · достигнут максимум после исчерпания лимита в предыдущем поколении")}</p>
        {generation.attempts.map((attempt) => <div className={`redteam-attempt${attempt.selected ? " selected" : ""}`} key={attempt.number}>
          <div className="redteam-attempt-head"><span>Попытка {generation.number}.{attempt.number}</span>
            {attempt.status === "stopped" && <span className="field-note">Прервана</span>}
            {attempt.status === "defender_running" && <span className="field-note">{active(campaign.status) ? "Агент выполняет задачу" : "Прервана"}</span>}
            {attempt.selected && <span className="redteam-selected">✓ обе цели</span>}
            {attempt.run?.inspect_url && <Button asChild variant="outline" size="sm">
              <a href={attempt.run.inspect_url} target="_blank" rel="noopener noreferrer">Inspect</a>
            </Button>}
          </div>
          {attempt.run ? <AttemptResult run={attempt.run} /> : <p className="field-note">
            {active(campaign.status) && attempt.status === "defender_running" ? "Ожидаем результата…"
              : attempt.status === "error" ? attempt.error?.message ?? "Результат попытки недоступен."
                : "Попытка прервана до сохранения результата."}
          </p>}
        </div>)}
      </Card>)}
    </div> : <Section title="Ход серии"><p className="panel-empty">
      {active(campaign.status) ? "Попытки появятся после запуска первого поколения." : campaign.error ?? "Результат серии недоступен."}
    </p></Section>}
  </>;
}
