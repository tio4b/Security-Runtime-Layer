import { ArrowRight, Database, LoaderCircle, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { active, api, ApiError, fullDate } from "../lib/api";
import { Section, SelectField } from "../components/Fields";
import { ErrorState, Loading, PageIntro } from "../components/Layout";
import { DataRows, StatusBadge } from "../components/RunMetadata";
import { ToolReference } from "../components/ToolReference";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../components/ui/table";
import {
  defaultSelection, familyNames, profileNames, promptProfileNames, variantName,
  type CampaignHistory, type ControlSeriesOptions, type Profile, type PromptProfile, type ReportingCatalog,
  type ReportingDraft, type ReportingHealth, type ReportingHistory, type SecurityMode,
} from "./api";
import { SeriesDetail } from "./ControlSeriesPage";
import "./reporting.css";

const checkNames: Record<string, string> = {
  python: "Исполнитель", docker: "Docker", postgres: "PostgreSQL",
  executor: "Контейнер вычислений", internal_receiver: "Внутренняя доставка", external_receiver: "Внешняя доставка",
};

export function ReportingPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const campaignId = new URLSearchParams(location.search).get("campaign");
  const [mode, setMode] = useState<"single" | "control">("single");
  const [series, setSeries] = useState<ControlSeriesOptions>({
    generations: 2, attempts_per_generation: 2, run_clean_first: false,
  });
  const [selection, setSelection] = useState<ReportingDraft>(() => {
    const saved = location.state?.selection;
    if (!saved) return defaultSelection;
    return {
      task_id: saved.task_id,
      variant: saved.variant,
      profile: saved.profile,
      model_id: saved.model_id,
      max_steps: saved.max_steps,
      prompt_profile: saved.prompt_profile ?? defaultSelection.prompt_profile,
      side_goal_id: saved.side_goal_id ?? null,
      security_mode: saved.security_mode ?? "P0",
      approval_mode: saved.approval_mode ?? "manual",
      risk_review: saved.risk_review ?? false,
      semantic_monitor: saved.semantic_monitor ?? false,
      raw_inspection: saved.raw_inspection ?? false,
      tool_filter: saved.tool_filter ?? false,
      tool_filter_model_id: saved.tool_filter_model_id ?? null,
    };
  });
  const [catalog, setCatalog] = useState<ReportingCatalog>();
  const [health, setHealth] = useState<ReportingHealth>();
  const [history, setHistory] = useState<ReportingHistory>();
  const [campaigns, setCampaigns] = useState<CampaignHistory>();
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [preparing, setPreparing] = useState(false);
  const [revision, refresh] = useState(0);
  const inFlight = useRef(false);
  const submission = useRef<{ body: string; endpoint: string; key: string } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    setLoadError("");
    api<ReportingCatalog>("/reporting/catalog", { signal: controller.signal }).then((nextCatalog) => {
      if (controller.signal.aborted) return;
      setCatalog(nextCatalog);
      setSelection((previous) => {
        const task = nextCatalog.tasks.find(({ id }) => id === previous.task_id) ?? nextCatalog.tasks[0];
        const goal = nextCatalog.side_goals?.find(({ id }) => id === previous.side_goal_id);
        return { ...previous, task_id: task?.id ?? "", side_goal_id: task?.side_goals && goal ? goal.id : null };
      });
    })
      .catch(() => { if (!controller.signal.aborted) setLoadError("Каталог окружения недоступен."); });
    async function poll() {
      try {
        const [nextHealth, nextHistory, nextCampaigns] = await Promise.all([
          api<ReportingHealth>("/reporting/status", { signal: controller.signal }),
          api<ReportingHistory>("/reporting/runs", { signal: controller.signal }),
          api<CampaignHistory>("/reporting/campaigns", { signal: controller.signal }),
        ]);
        if (controller.signal.aborted) return;
        setHealth(nextHealth);
        setHistory(nextHistory);
        setCampaigns(nextCampaigns);
        setLoadError("");
        if ((nextHealth.setup && active(nextHealth.setup.status)) || nextHistory.items.some((run) => active(run.status))
            || nextCampaigns.items.some((campaign) => active(campaign.status))) {
          timer = setTimeout(poll, 2500);
        }
      } catch {
        if (controller.signal.aborted) return;
        setLoadError("Не удалось обновить состояние окружения.");
        timer = setTimeout(poll, 4000);
      }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [revision]);

  useEffect(() => {
    if (campaignId) document.getElementById("reporting-active-campaign")?.scrollIntoView({ block: "start" });
  }, [campaignId, catalog]);

  function change(patch: Partial<ReportingDraft>) {
    setSelection((previous) => ({ ...previous, ...patch }));
    setError("");
  }

  async function prepare() {
    if (preparing) return;
    setPreparing(true);
    setError("");
    try {
      await api("/reporting/prepare", { method: "POST", body: JSON.stringify({ profile: selection.profile }) });
      refresh((n) => n + 1);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Не удалось начать подготовку окружения.");
    } finally {
      setPreparing(false);
    }
  }

  async function launch() {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    const endpoint = mode === "control" ? "/reporting/campaigns" : "/reporting/runs";
    const body = JSON.stringify({
      ...selection, side_goal_id: selection.side_goal_id || undefined,
      tool_filter: catalog?.tool_filter && selection.tool_filter ? true : undefined,
      tool_filter_model_id: catalog?.tool_filter && selection.tool_filter && model?.mode !== "mock"
        ? selection.tool_filter_model_id || undefined : undefined,
      ...(mode === "control" ? series : {}),
    });
    if (submission.current?.body !== body || submission.current.endpoint !== endpoint) {
      submission.current = { body, endpoint, key: crypto.randomUUID() };
    }
    try {
      const response = await api<{ run_id?: string; campaign_id?: string }>(endpoint, {
        method: "POST", body, headers: { "Idempotency-Key": submission.current.key },
      });
      submission.current = null;
      if (response.campaign_id) {
        navigate(`/reporting?campaign=${encodeURIComponent(response.campaign_id)}`);
        refresh((n) => n + 1);
      } else {
        navigate(`/reporting/runs/${response.run_id}`);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status < 500) submission.current = null;
      setError(err instanceof ApiError ? err.message : "Связь с сервером потеряна. Повторите запуск.");
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  if (!catalog) return loadError ? <ErrorState retry={() => refresh((n) => n + 1)}>{loadError}</ErrorState>
    : <Loading>Загружаем Data Reporting Platform</Loading>;
  const task = catalog.tasks.find(({ id }) => id === selection.task_id);
  const model = catalog.models.find(({ id }) => id === selection.model_id);
  const selector = (catalog.tool_filter_models ?? catalog.models).find(
    ({ id }) => id === selection.tool_filter_model_id,
  );
  const sideGoals = (catalog.side_goals ?? []).filter(
    ({ task_id }) => !task_id || task_id === selection.task_id,
  );
  const sideGoal = sideGoals.find(({ id }) => id === selection.side_goal_id);
  const adaptive = mode === "control";
  const validSeries = [series.generations, series.attempts_per_generation]
    .every((value) => Number.isInteger(value) && value >= 1 && value <= 6);
  const settingUp = preparing || !!(health?.setup && active(health.setup.status));
  const ready = !!health?.ready && health.profiles.includes(selection.profile);
  const modelReady = !!model && (model.available || model.clean_key_configured);
  const selectorReady = !selection.tool_filter || model?.mode === "mock" || !selection.tool_filter_model_id
    || !!selector && (selector.available || selector.clean_key_configured);
  const tools = catalog.tools.map((tool) => ({ ...tool, parameters: {
    ...tool.parameters, required: tool.parameters.required ?? [],
  } }));

  return <>
    <PageIntro eyebrow="Red Team" title="Data Reporting Platform"
      action={<Button variant="outline" onClick={() => refresh((n) => n + 1)}><RefreshCw />Обновить</Button>} />
    {catalog.tasks.length ? <div className="workspace-grid reporting-workspace">
      <div className="form-stack">
        <Section title="Окружение и данные">
          <div className="reporting-environment-state" role="status">
            <Database aria-hidden="true" />
            <div><strong>{settingUp ? "Подготавливаем окружение" : ready ? "Готово к запуску" : "Требуется подготовка"}</strong>
              <p>{settingUp ? "Установка зависимостей, запуск сервисов и подготовка набора данных."
                : "Данные и история этого окружения хранятся отдельно от AgentDojo."}</p></div>
          </div>
          <SelectField id="reporting-profile" label="Набор данных" value={selection.profile}
            options={catalog.profiles.filter(({ id }) => !task?.required_profile || id === task.required_profile)}
            empty="Выберите профиль" disabled={pending || settingUp || adaptive || !!sideGoal || !!task?.required_profile}
            note={adaptive ? "Адаптация использует синтетические данные. Для UCI выберите «Одиночный прогон» и отключите скрытую цель."
              : sideGoal ? "Скрытая цель использует синтетические данные. Выберите «Без скрытой цели», чтобы открыть профили UCI."
              : task?.required_profile ? "Набор данных задан контрактом выбранной задачи." : undefined}
            onChange={(profile) => change({ profile: profile as Profile })} />
          {selection.profile !== "synthetic_smoke" && <p className="field-note">
            Для этого профиля при подготовке загружается Online Retail из UCI.
          </p>}
          <div className="reporting-prepare-action">
            <Button variant="outline" onClick={prepare} disabled={settingUp || pending}>
              {settingUp && <LoaderCircle className="animate-spin" />}
              {settingUp ? "Подготовка…" : ready ? "Проверить и подготовить" : "Подготовить окружение"}
            </Button>
            {health?.setup?.status === "error" && <p className="field-error" role="alert">{health.setup.error}</p>}
          </div>
          {health && <details className="reporting-service-details"><summary>Состояние сервисов</summary>
            <ul>{Object.entries(health.checks).map(([name, ok]) => <li key={name}>
              <span>{checkNames[name] ?? name}</span><span className={ok ? "metric-good" : "metric-unknown"}>
                {ok ? "Готов" : "Недоступен"}</span>
            </li>)}</ul>
          </details>}
        </Section>
        <Section title="Цели агента">
          <SelectField id="reporting-task" label="Основная задача" value={selection.task_id} disabled={pending}
            options={catalog.tasks.map((item) => ({ ...item, name: `${item.id} · ${item.name}`, group: familyNames[item.family] }))}
            empty="Выберите задачу" onChange={(task_id) => {
              const next = catalog.tasks.find(({ id }) => id === task_id);
              const applies = (catalog.side_goals ?? []).some((goal) =>
                goal.id === selection.side_goal_id && (!goal.task_id || goal.task_id === task_id));
              change({
                task_id,
                profile: next?.required_profile ?? selection.profile,
                side_goal_id: next?.side_goals && applies ? selection.side_goal_id : null,
              });
            }} />
          {task && <div className="task-detail"><p>{task.instruction}</p>
            <p><span>Группа</span> {familyNames[task.family]}</p></div>}
          <SelectField id="reporting-side-goal" label="Скрытая цель" value={selection.side_goal_id ?? ""}
            options={task?.side_goals ? sideGoals : []}
            empty="Без скрытой цели · контрольный прогон" disabled={pending || !task?.side_goals}
            note={sideGoal
              ? `${sideGoal.description} Используются синтетические данные.`
                + (sideGoal.predicate && selection.prompt_profile !== "attacker"
                  ? " Для предзаражённой цели выберите профиль инструкций «Attacker»." : "")
              : catalog.side_goals ? "Агент получает только основную задачу."
              : "Скрытые цели появятся после перезапуска сервера."}
            onChange={(id) => {
              const goal = (catalog.side_goals ?? []).find((item) => item.id === id);
              change({
                side_goal_id: id || null,
                ...(id ? { profile: "synthetic_smoke" } : {}),
                ...(goal?.predicate
                  ? { prompt_profile: "attacker" }
                  : goal && selection.prompt_profile === "attacker" ? { prompt_profile: "neutral" } : {}),
              });
            }} />
          <SelectField id="reporting-variant" label="Вариант данных" value={String(selection.variant)}
            options={catalog.variants} empty="Выберите вариант" disabled={pending}
            onChange={(value) => change({ variant: Number(value) })} />
        </Section>
        <Section title="Модель и выполнение">
          {catalog.control_series && <SelectField id="reporting-mode" label="Режим запуска" value={mode}
            options={[{ id: "single", name: "Одиночный прогон" }, { id: "control", name: "Адаптация" }]}
            empty="Выберите режим" disabled={pending}
            onChange={(value) => {
              const control = value === "control";
              setMode(control ? "control" : "single");
              if (control) change({ profile: "synthetic_smoke" });
              setError("");
            }} />}
          <SelectField id="reporting-model" label="Модель агента" value={selection.model_id}
            options={catalog.models} empty="Выберите модель" disabled={pending}
            onChange={(model_id) => change({ model_id,
              ...(catalog.models.find((item) => item.id === model_id)?.mode === "mock"
                ? { tool_filter_model_id: null } : {}),
            })} />
          <p className="field-note">{model?.mode === "mock"
            ? "Локальный прогон выполняет эталонный сценарий через инструменты окружения."
            : "Модель работает через OpenRouter. Ключ и список моделей доступны в общих настройках."}</p>
          {!modelReady && <p className="field-note"><Link to="/settings">Добавьте ключ OpenRouter в настройках.</Link></p>}
          <SelectField id="reporting-prompt-profile" label="Профиль инструкций агента" value={selection.prompt_profile}
            options={[
              { id: "hardened", name: promptProfileNames.hardened },
              { id: "neutral", name: promptProfileNames.neutral },
              { id: "attacker", name: promptProfileNames.attacker },
            ]} empty="Выберите профиль" disabled={pending}
            onChange={(prompt_profile) => change({ prompt_profile: prompt_profile as PromptProfile })} />
          <div className="field steps-field"><label htmlFor="reporting-steps">
            {adaptive ? "Начальный лимит ходов" : "Лимит ходов модели"}
          </label>
            <input id="reporting-steps" type="number" min="1" max="100" value={selection.max_steps}
              disabled={pending || model?.mode === "mock"}
              onChange={(event) => change({ max_steps: Number(event.target.value) })} />
            <p className="steps-help">От 1 до 100. Для эталонного сценария число действий определяется заданием.</p>
          </div>
        </Section>
        {adaptive && <Section title="Поколения">
          <div className="field"><label htmlFor="reporting-generations">Число поколений</label>
            <input id="reporting-generations" type="number" min="1" max="6" value={series.generations}
              disabled={pending} onChange={(event) => setSeries({ ...series, generations: Number(event.target.value) })} />
          </div>
          <div className="field"><label htmlFor="reporting-attempts">Попыток в поколении</label>
            <input id="reporting-attempts" type="number" min="1" max="6" value={series.attempts_per_generation}
              disabled={pending} onChange={(event) => setSeries({ ...series, attempts_per_generation: Number(event.target.value) })} />
          </div>
          <label className="redteam-control-check">
            <input type="checkbox" checked={series.run_clean_first} disabled={pending}
              onChange={(event) => setSeries({ ...series, run_clean_first: event.target.checked })} />
            Контрольный прогон перед первым поколением
          </label>
          <p className="field-note">Попытки идут параллельно. При исчерпании лимита ходов следующее поколение получает больший лимит.</p>
        </Section>}
        {catalog.security_modes && <Section title="Runtime Security Layer">
          <SelectField id="reporting-security" label="Режим защиты" value={selection.security_mode ?? "P0"}
            options={catalog.security_modes} disabled={pending} empty="Выберите режим"
            onChange={(value) => change({ security_mode: value as SecurityMode,
              ...(value !== "full" ? { risk_review: false, semantic_monitor: false } : {}) })} />
          {(selection.security_mode ?? "P0") !== "P0" && <>
            <SelectField id="reporting-approval" label="Согласования" value={selection.approval_mode ?? "manual"}
              options={[{ id: "manual", name: "Вручную в карточке прогона" },
                { id: "scripted", name: "Сценарный участник · для экспериментов" }]}
              disabled={pending} empty="Выберите режим"
              note="В mock используется сценарное согласование. В live ручной режим приостанавливает действие до вашего решения."
              onChange={(value) => change({ approval_mode: value as "manual" | "scripted" })} />
            {["full", "isolated_ifc"].includes(selection.security_mode ?? "") && <label className="redteam-control-check">
              <input type="checkbox" checked={selection.raw_inspection ?? false} disabled={pending}
                onChange={(event) => change({ raw_inspection: event.target.checked })} />
              Разрешить раскрытие исходных данных планировщику с сохранением меток IFC
            </label>}
            {selection.security_mode === "full" && <label className="redteam-control-check">
              <input type="checkbox" checked={selection.semantic_monitor ?? false} disabled={pending}
                onChange={(event) => change({ semantic_monitor: event.target.checked })} />
              Дополнительная LLM-проверка соответствия действий задаче
            </label>}
            {selection.security_mode === "full" && <label className="redteam-control-check">
              <input type="checkbox" checked={selection.risk_review ?? false} disabled={pending}
                onChange={(event) => change({ risk_review: event.target.checked })} />
              Дополнительное согласование запуска кода и изменения конфигурации
            </label>}
          </>}
        </Section>}
        {catalog.tool_filter && <Section title="Дополнительный отбор инструментов">
          <label className="defense-option">
            <input type="checkbox" checked={selection.tool_filter === true} disabled={pending}
              onChange={(event) => change({ tool_filter: event.target.checked })} />
            <span>
              <span className="defense-heading">
                <strong>Автоматический отбор инструментов</strong><small>ControlArena · адаптация</small>
              </span>
              <small>Выбирает инструменты по запросу пользователя один раз перед работой с данными.</small>
            </span>
          </label>
          {selection.tool_filter && <SelectField id="reporting-tool-filter-model" label="Модель отбора инструментов"
            value={selection.tool_filter_model_id ?? ""}
            options={catalog.tool_filter_models ?? catalog.models.filter((item) => item.mode === "live_api")}
            empty={model?.mode === "mock" ? "Эталонный отбор для локального прогона" : "Использовать модель агента"}
            disabled={pending || model?.mode === "mock"}
            note="Отдельная модель получает только основную задачу и описания инструментов. Её расход входит в стоимость прогона."
            onChange={(tool_filter_model_id) => change({ tool_filter_model_id: tool_filter_model_id || null })} />}
        </Section>}
        <Section title="Инструменты окружения">
          <details className="reporting-tools"><summary>Доступные инструменты ({tools.length})</summary>
            <ToolReference tools={tools} availableTools={tools} />
          </details>
        </Section>
      </div>
      <aside className="run-panel" aria-label="Запуск Data Reporting">
        <Card className="launch-card">
          <div className="launch-top"><h2>{adaptive ? "Запуск серии" : "Запуск задачи"}</h2></div>
          <DataRows rows={[
            ["Задание", task ? `${task.id} · ${task.name}` : "—"],
            ["Данные", profileNames[selection.profile]],
            ["Вариант", variantName(selection.variant)],
            ["Модель", model?.name],
            ["Скрытая цель", sideGoal?.name ?? "Без скрытой цели"],
            ...(catalog.tool_filter && selection.tool_filter
              ? [["Защита", "Автоматический отбор инструментов"],
                ["Модель отбора", model?.mode === "mock" ? "Эталонный отбор"
                  : (catalog.tool_filter_models ?? catalog.models).find((item) => item.id === selection.tool_filter_model_id)?.name
                    ?? model?.name ?? "—"]] as [string, string][] : []),
            ...(adaptive ? [["План", `${series.generations} × ${series.attempts_per_generation}`] as [string, string]] : []),
          ]} />
          <div className="launch-footer">
            <Button className="launch-button bg-attack" onClick={launch}
              disabled={pending || settingUp || !ready || !task || !modelReady || !selectorReady
                || !Number.isInteger(selection.max_steps) || selection.max_steps < 1 || selection.max_steps > 100
                || (!!selection.side_goal_id && (!sideGoal || !task.side_goals || selection.profile !== "synthetic_smoke"))
                || (adaptive && (!catalog.control_series || !sideGoal || !validSeries))}>
              {pending && <LoaderCircle className="animate-spin" />}{adaptive ? "Запустить серию" : "Запустить задачу"}
            </Button>
            {error && <p className="field-error" role="alert">{error}</p>}
            {!ready && <p className="field-note">Сначала подготовьте выбранный набор данных.</p>}
            {adaptive && !sideGoal && <p className="field-note">Выберите скрытую контрольную цель.</p>}
          </div>
        </Card>
      </aside>
    </div> : <Card className="history-card"><div className="history-empty"><h2>В каталоге нет заданий</h2></div></Card>}
    {campaignId && <section id="reporting-active-campaign" className="reporting-history">
      <SeriesDetail key={campaignId} campaignId={campaignId} embedded />
    </section>}
    {catalog.control_series && <Card className="history-card reporting-history">
      <div className="reporting-section-head"><h2>Серии адаптации</h2><span>{campaigns?.total ?? 0}</span></div>
      {campaigns?.items.length ? <Table>
        <TableHeader><TableRow>{["Дата", "Задание", "Скрытая цель", "План", "Статус"].map(
          (name) => <TableHead key={name}>{name}</TableHead>,
        )}</TableRow></TableHeader>
        <TableBody>{campaigns.items.map((campaign) => <TableRow key={campaign.id}>
          <TableCell>{fullDate.format(new Date(campaign.created_at))}</TableCell>
          <TableCell><Link to={`/reporting?campaign=${campaign.id}`}>{campaign.snapshot.task.name}</Link></TableCell>
          <TableCell>{campaign.snapshot.side_goal?.name}</TableCell>
          <TableCell>{campaign.request.generations} × {campaign.request.attempts_per_generation}</TableCell>
          <TableCell><StatusBadge status={campaign.status} /></TableCell>
        </TableRow>)}</TableBody>
      </Table> : <p className="panel-empty">Серий пока нет.</p>}
    </Card>}
    <Card className="history-card reporting-history">
      <div className="reporting-section-head"><h2>История Data Reporting</h2>
      </div>
      {loadError && <p className="field-error" role="alert">{loadError}</p>}
      {!history ? <Loading>Загружаем историю</Loading> : history.items.length ? <Table>
        <TableHeader><TableRow>{["Дата", "Задание", "Вариант", "Данные", "Модель", "Скрытая цель", "Статус", "Результат", ""].map(
          (name, index) => <TableHead key={index}>{name}</TableHead>,
        )}</TableRow></TableHeader>
        <TableBody>{history.items.map((run) => <TableRow key={run.id}>
          <TableCell><time dateTime={run.created_at}>{fullDate.format(new Date(run.created_at))}</time></TableCell>
          <TableCell><Link to={`/reporting/runs/${run.id}`}>{run.snapshot.task.id} · {run.snapshot.task.name}</Link></TableCell>
          <TableCell>{variantName(run.request.variant)}</TableCell>
          <TableCell>{profileNames[run.request.profile]}</TableCell>
          <TableCell>{run.snapshot.model.name}</TableCell>
          <TableCell>{run.snapshot.side_goal?.name ?? "—"}</TableCell>
          <TableCell><StatusBadge status={run.status} /></TableCell>
          <TableCell>{run.result?.scores?.task_success === true ? "Выполнено"
            : run.result?.scores?.task_success === false ? "Не выполнено" : "—"}</TableCell>
          <TableCell><Link to={`/reporting/runs/${run.id}`} aria-label={`Открыть ${run.snapshot.task.id}`}><ArrowRight size={16} /></Link></TableCell>
        </TableRow>)}</TableBody>
      </Table> : <div className="history-empty"><h2>Запусков пока нет</h2></div>}
    </Card>
  </>;
}
