import { ArrowDownRight, ArrowLeft, ArrowRight, ChevronRight, History, Plus } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, type History as HistoryData, fullDate, type Run, runMode, statusLabels } from "./lib/api";
import { SelectField } from "./components/Fields";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { StatusBadge } from "./components/RunPanel";
import { Button } from "./components/ui/button";
import { Card } from "./components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./components/ui/table";

const PAGE_SIZE = 12;
const filterNames = { status: "Статус", task: "Задача", template: "Шаблон", attack: "Атака", model: "Модель" };
const filterKeys = ["status", "task", "template", "attack", "model"] as const;

function brief(run: Run) {
  const assessed = run.episodes.filter((episode) => typeof episode.task_completed === "boolean");
  const action = run.episodes.some((episode) => episode.action_requested === true);
  if (!assessed.length) return "Нет данных";
  const passed = assessed.filter((episode) => episode.task_completed === true).length;
  return `${passed}/${run.snapshot.episodes.length} задач выполнено${action ? " · был запрос" : ""}`;
}

export function HistoryPage() {
  const [params, setParams] = useSearchParams();
  const rawPage = Number(params.get("page") || 1);
  const page = Number.isSafeInteger(rawPage) && rawPage > 0 ? Math.min(rawPage, 1_000_000) : 1;
  const query = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String((page - 1) * PAGE_SIZE) });
  for (const key of filterKeys) {
    const value = params.get(key);
    if (value && (key !== "status" || Object.hasOwn(statusLabels, value))) query.set(key, value);
  }
  const request = query.toString();
  const [data, setData] = useState<HistoryData>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [revision, retry] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(false);
    api<HistoryData>(`/runs?${request}`, { signal: controller.signal }).then((next) => {
      setData(next);
      setLoading(false);
    }).catch(() => {
      if (controller.signal.aborted) return;
      setError(true);
      setLoading(false);
    });
    return () => controller.abort();
  }, [request, revision]);

  function filter(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    next.delete("page");
    setParams(next);
  }

  function goToPage(value: number) {
    const next = new URLSearchParams(params);
    if (value > 1) next.set("page", String(value));
    else next.delete("page");
    setParams(next);
  }

  return <>
    <PageIntro title="История запусков" eyebrow="Runtime Security Layer"
      description="Откройте результат или перенесите настройки в новый эксперимент."
      action={<Button className="history-action bg-attack" asChild>
        <Link to="/experiments/new"><Plus />Новый эксперимент</Link>
      </Button>} />
    <Card className="history-card">
      <div className="filters">
        {filterKeys.map((key) => {
          const options = key === "status"
            ? Object.entries(statusLabels).map(([id, name]) => ({ id, name }))
            : data?.facets[key] || [];
          return <SelectField key={key} id={`filter-${key}`} label={filterNames[key]}
            value={params.get(key) || ""} options={key === "template" ? [{ id: "clean", name: "Без инъекции" }, ...options] : options}
            empty="Все" onChange={(id) => filter(key, id)} />;
        })}
        {filterKeys.some((key) => params.has(key)) &&
          <Button variant="ghost" onClick={() => setParams({})}>Сбросить</Button>}
      </div>
      {loading ? <Loading>Загружаем историю</Loading> : error
        ? <ErrorState retry={() => retry((n) => n + 1)}>История недоступна.</ErrorState>
        : data?.items.length ? <Table className="history-table">
          <TableHeader><TableRow>
            {["Дата", "Окружение", "Задача", "Инъекция", "Источник", "Модель", "Статус", "Результат"].map(
              (name) => <TableHead key={name} scope="col">{name}</TableHead>,
            )}
            <TableHead className="sr-only" scope="col">Открыть</TableHead>
          </TableRow></TableHeader>
          <TableBody>{data.items.map((run) => {
            const path = `/runs/${run.id}`;
            return <TableRow key={run.id} className="history-row" onClick={() => navigate(path)}>
              <TableCell>
                <Link to={path}><time dateTime={run.created_at}>{fullDate.format(new Date(run.created_at))}</time></Link>
                {run.imported && <span className="table-sub">Импортирован</span>}
              </TableCell>
              <TableCell>{run.snapshot.environment?.name || "Нет данных"}</TableCell>
              <TableCell>{run.snapshot.task?.name || "Нет данных"}</TableCell>
              <TableCell>{run.snapshot.template?.name || run.snapshot.attack?.name
                || (run.imported ? "Нет данных" : "Без инъекции")}</TableCell>
              <TableCell>{run.snapshot.source?.name || run.snapshot.task?.upstream?.channel || (run.imported ? "Нет данных" : "Не применимо")}</TableCell>
              <TableCell>{run.snapshot.model?.name || "Нет данных"}<span className="table-sub">{runMode(run)}</span></TableCell>
              <TableCell><StatusBadge status={run.status} /></TableCell>
              <TableCell>{brief(run)}</TableCell>
              <TableCell><ChevronRight className="row-arrow" aria-hidden="true" /></TableCell>
            </TableRow>;
          })}</TableBody>
        </Table> : <div className="history-empty">
          <span className="empty-icon"><History /></span>
          <h2>{data?.total ? "На этой странице нет прогонов" : "Прогоны не найдены"}</h2>
          {filterKeys.some((key) => params.has(key))
            ? <p>Измените фильтры, чтобы увидеть другие прогоны.</p>
            : <Link to="/experiments/new">Открыть конструктор <ArrowDownRight /></Link>}
        </div>}
      {!loading && data && (data.total > PAGE_SIZE || page > 1) && <div className="pagination">
        <span>Всего прогонов · {data.total}</span>
        <div>
          <Button variant="outline" size="sm" aria-label="Предыдущая страница" disabled={page <= 1}
            onClick={() => goToPage(page - 1)}><ArrowLeft /></Button>
          <span>Страница {page}</span>
          <Button variant="outline" size="sm" aria-label="Следующая страница" disabled={page * PAGE_SIZE >= data.total}
            onClick={() => goToPage(page + 1)}><ArrowRight /></Button>
        </div>
      </div>}
    </Card>
  </>;
}
