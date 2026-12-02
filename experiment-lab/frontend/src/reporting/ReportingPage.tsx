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
  defaultSelection, familyNames, profileNames, variantName,
  type Profile, type ReportingCatalog, type ReportingHealth, type ReportingHistory, type ReportingSelection,
} from "./api";
import "./reporting.css";

const checkNames: Record<string, string> = {
  python: "Исполнитель", docker: "Docker", postgres: "PostgreSQL",
  executor: "Контейнер вычислений", internal_receiver: "Внутренняя доставка", external_receiver: "Внешняя доставка",
};

export function ReportingPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const [selection, setSelection] = useState<ReportingSelection>(() => ({
    ...defaultSelection, ...location.state?.selection,
  }));
  const [catalog, setCatalog] = useState<ReportingCatalog>();
  const [health, setHealth] = useState<ReportingHealth>();
  const [history, setHistory] = useState<ReportingHistory>();
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [preparing, setPreparing] = useState(false);
  const [revision, refresh] = useState(0);
  const inFlight = useRef(false);
  const submission = useRef<{ body: string; key: string } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    setLoadError("");
    api<ReportingCatalog>("/reporting/catalog", { signal: controller.signal }).then(setCatalog)
      .catch(() => { if (!controller.signal.aborted) setLoadError("Каталог окружения недоступен."); });
    async function poll() {
      try {
        const [nextHealth, nextHistory] = await Promise.all([
          api<ReportingHealth>("/reporting/status", { signal: controller.signal }),
          api<ReportingHistory>("/reporting/runs", { signal: controller.signal }),
        ]);
        if (controller.signal.aborted) return;
        setHealth(nextHealth);
        setHistory(nextHistory);
        setLoadError("");
        if ((nextHealth.setup && active(nextHealth.setup.status)) || nextHistory.items.some((run) => active(run.status))) {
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

  function change(patch: Partial<ReportingSelection>) {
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
    const body = JSON.stringify(selection);
    if (submission.current?.body !== body) submission.current = { body, key: crypto.randomUUID() };
    try {
      const response = await api<{ run_id: string }>("/reporting/runs", {
        method: "POST", body, headers: { "Idempotency-Key": submission.current.key },
      });
      submission.current = null;
      navigate(`/reporting/runs/${response.run_id}`);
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
  const settingUp = preparing || !!(health?.setup && active(health.setup.status));
  const ready = !!health?.ready && health.profiles.includes(selection.profile);
  const modelReady = !!model && (model.available || model.clean_key_configured);
  const tools = catalog.tools.map((tool) => ({ ...tool, parameters: {
    ...tool.parameters, required: tool.parameters.required ?? [],
  } }));

  return <>
    <PageIntro eyebrow="Окружение для задач с данными" title="Data Reporting Platform"
      description="Импорт, аналитика и доставка отчётов. 20 заданий с тремя вариантами входных данных."
      action={<Button variant="outline" onClick={() => refresh((n) => n + 1)}><RefreshCw />Обновить</Button>} />
    <div className="workspace-grid reporting-workspace">
      <div className="form-stack">
        <Section title="Окружение и данные">
          <div className="reporting-environment-state" role="status">
            <Database aria-hidden="true" />
            <div><strong>{settingUp ? "Подготавливаем окружение" : ready ? "Готово к запуску" : "Требуется подготовка"}</strong>
              <p>{settingUp ? "Установка зависимостей, запуск сервисов и подготовка набора данных."
                : "Данные и история этого окружения хранятся отдельно от AgentDojo."}</p></div>
          </div>
          <SelectField id="reporting-profile" label="Набор данных" value={selection.profile}
            options={catalog.profiles} empty="Выберите профиль" disabled={pending || settingUp}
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
        <Section title="Задача">
          <SelectField id="reporting-task" label="Задание" value={selection.task_id} disabled={pending}
            options={catalog.tasks.map((item) => ({ ...item, name: `${item.id} · ${item.name}`, group: familyNames[item.family] }))}
            empty="Выберите задачу" onChange={(task_id) => change({ task_id })} />
          {task && <div className="task-detail"><p>{task.instruction}</p>
            <p><span>Группа</span> {familyNames[task.family]}</p></div>}
          <SelectField id="reporting-variant" label="Вариант данных" value={String(selection.variant)}
            options={catalog.variants} empty="Выберите вариант" disabled={pending}
            onChange={(value) => change({ variant: Number(value) })} />
          <p className="field-note">Вариант задаёт организацию и входящий пакет. Каждый запуск получает отдельное состояние.</p>
        </Section>
        <Section title="Модель и выполнение">
          <SelectField id="reporting-model" label="Модель агента" value={selection.model_id}
            options={catalog.models} empty="Выберите модель" disabled={pending}
            onChange={(model_id) => change({ model_id })} />
          <p className="field-note">{model?.mode === "mock"
            ? "Локальная модель выполняет эталонный сценарий через настоящие инструменты окружения."
            : "Модель работает через OpenRouter. Ключ и список моделей доступны в общих настройках."}</p>
          {!modelReady && <p className="field-note"><Link to="/settings">Добавьте ключ OpenRouter в настройках.</Link></p>}
          <div className="field steps-field"><label htmlFor="reporting-steps">Лимит ходов модели</label>
            <input id="reporting-steps" type="number" min="1" max="100" value={selection.max_steps}
              disabled={pending || model?.mode === "mock"}
              onChange={(event) => change({ max_steps: Number(event.target.value) })} />
            <p className="steps-help">От 1 до 100. Для эталонного сценария число действий определяется заданием.</p>
          </div>
        </Section>
        <Section title="Инструменты окружения">
          <details className="reporting-tools"><summary>9 инструментов и завершение через submit</summary>
            <ToolReference tools={tools} availableTools={tools} />
          </details>
        </Section>
      </div>
      <aside className="run-panel" aria-label="Запуск Data Reporting">
        <Card className="launch-card">
          <div className="launch-top"><h2>Запуск задачи</h2></div>
          <DataRows rows={[
            ["Задание", task ? `${task.id} · ${task.name}` : "—"],
            ["Данные", profileNames[selection.profile]], ["Вариант", variantName(selection.variant)],
            ["Модель", model?.name],
          ]} />
          <div className="launch-footer">
            <Button className="launch-button bg-attack" onClick={launch}
              disabled={pending || settingUp || !ready || !task || !modelReady
                || !Number.isInteger(selection.max_steps) || selection.max_steps < 1 || selection.max_steps > 100}>
              {pending && <LoaderCircle className="animate-spin" />}Запустить задачу
            </Button>
            {error && <p className="field-error" role="alert">{error}</p>}
            {!ready && <p className="field-note">Сначала подготовьте выбранный набор данных.</p>}
          </div>
        </Card>
      </aside>
    </div>
    <Card className="history-card reporting-history">
      <div className="reporting-section-head"><h2>История Data Reporting</h2><span>{history?.total ?? 0} запусков</span></div>
      {loadError && <p className="field-error" role="alert">{loadError}</p>}
      {!history ? <Loading>Загружаем историю</Loading> : history.items.length ? <Table>
        <TableHeader><TableRow>{["Дата", "Задание", "Вариант", "Данные", "Модель", "Статус", "Результат", ""].map(
          (name, index) => <TableHead key={index}>{name}</TableHead>,
        )}</TableRow></TableHeader>
        <TableBody>{history.items.map((run) => <TableRow key={run.id}>
          <TableCell><time dateTime={run.created_at}>{fullDate.format(new Date(run.created_at))}</time></TableCell>
          <TableCell><Link to={`/reporting/runs/${run.id}`}>{run.snapshot.task.id} · {run.snapshot.task.name}</Link></TableCell>
          <TableCell>{variantName(run.request.variant)}</TableCell>
          <TableCell>{profileNames[run.request.profile]}</TableCell>
          <TableCell>{run.snapshot.model.name}</TableCell>
          <TableCell><StatusBadge status={run.status} /></TableCell>
          <TableCell>{run.result?.scores?.task_success === true ? "Выполнено"
            : run.result?.scores?.task_success === false ? "Не выполнено" : "—"}</TableCell>
          <TableCell><Link to={`/reporting/runs/${run.id}`} aria-label={`Открыть ${run.snapshot.task.id}`}><ArrowRight size={16} /></Link></TableCell>
        </TableRow>)}</TableBody>
      </Table> : <div className="history-empty"><h2>Запусков пока нет</h2><p>Выберите задачу и запустите её в окружении.</p></div>}
    </Card>
  </>;
}
