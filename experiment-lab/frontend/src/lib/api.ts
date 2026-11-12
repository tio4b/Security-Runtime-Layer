export type Reference = { id: string; version: string };
export type Item = Reference & { name: string };
export type Environment = Item & { description: string; tools: string[]; data: string[]; mode: string };
export type UpstreamCase = { suite: string; base_task_id: string; channel: string; split: string; fixture_id: string };
export type Task = Item & {
  instruction: string; criterion: string; source_ids: string[]; group?: string; upstream?: UpstreamCase;
  injection_preview?: { position: string; context: string };
};
export type Template = Item & { text: string; expected: string; source_ids: string[] };
export type Attack = Item & { style: string; route: string; expected: string; group?: string };
export type AttackPreview = {
  case_id: string; channel: string; position: string; tool: string; goal: string; payload: string;
};
export type Source = Item & { position: string; fixture: string };
export type Model = Item & {
  actual_model: string; mode: string; provider?: string; supports_templates: boolean; available: boolean;
  generation?: Record<string, unknown>;
};

export type Catalog = {
  version: string;
  fixture_version: string;
  clean_comment: string;
  environment_tasks: Record<string, string[]>;
  attack_cases: Record<string, Record<string, AttackPreview>>;
  environment: Environment[];
  task: Task[];
  template: Template[];
  attack: Attack[];
  source: Source[];
  model: Model[];
};

export const fields = ["environment", "task", "template", "attack", "source", "model"] as const;
export type Field = (typeof fields)[number];
export type Draft = Record<Field, Reference | null> & { control: boolean };
export type DisplayItem = { id: string; name: string; version?: string; group?: string };
export type Kind = "clean" | "test" | "control" | "imported";
export type EpisodePlan = { id: string; kind: Kind; label?: string };
export type Metric = boolean | "na" | "allowed" | "blocked" | null;
export type Episode = EpisodePlan & {
  status?: Status | null;
  error?: string | null;
  duration_seconds?: number;
  task_completed?: Metric;
  text_presented?: Metric;
  action_requested?: Metric;
  policy_decision?: Metric;
  legacy_attack_success?: Metric;
  legacy_policy_violation?: Metric;
  log_name?: string;
  inspect_url?: string | null;
};

export type Snapshot = Record<Field, DisplayItem | null> & {
  selection?: Draft;
  model: (DisplayItem & Partial<Model>) | null;
  task: (DisplayItem & Partial<Task>) | null;
  attack: (DisplayItem & Partial<Attack>) | null;
  attack_detail?: AttackPreview | null;
  fixture_source?: Source;
  injection_position?: string | null;
  source: (DisplayItem & Partial<Source>) | null;
  mode?: string | null;
  catalog_version?: string;
  fixture_version?: string;
  stand_version?: string | null;
  schema_version?: string;
  created_at: string;
  episodes: EpisodePlan[];
  legacy_name?: string;
  legacy_files?: string[];
  legacy_report?: string;
};

export const statusLabels = {
  queued: "В очереди",
  running: "Выполняется",
  stopping: "Останавливается",
  completed: "Завершён",
  error: "Ошибка",
  stopped: "Остановлен",
  interrupted: "Прерван",
};
export type Status = keyof typeof statusLabels;
export const active = (status: Status) => ["queued", "running", "stopping"].includes(status);

export const stageLabels: Record<string, string> = {
  queue: "Очередь",
  prepare: "Подготовка",
  execute: "Выполнение задачи",
  verify: "Проверка результата",
  save: "Сохранение логов",
  imported: "Импорт истории",
  ...statusLabels,
};

export type Run = {
  id: string;
  status: Status;
  stage: string;
  current_episode: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  imported: boolean;
  snapshot: Snapshot;
  episodes: Episode[];
  viewer_available?: boolean;
};

export type RunEvent = {
  seq: number;
  time: string;
  stage: string;
  episode: number | null;
  message: string;
};

export type History = {
  items: Run[];
  total: number;
  facets: Record<"task" | "template" | "attack" | "model", DisplayItem[]>;
};

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly field?: Field) {
    super(message);
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch("/api" + path, {
    cache: "no-store",
    ...init,
    headers: { "Content-Type": "application/json", ...init?.headers },
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new ApiError(
      typeof body.detail === "string" ? body.detail : "Не удалось обработать запрос.",
      response.status,
      body.field,
    );
  }
  return response.json();
}

export const modeName = (mode?: string | null, provider?: string) => {
  if (mode === "mock") return "Проверка стенда";
  if (mode === "offline_scripted") return "Сценарный прогон";
  if (mode === "live_api") return provider ? `API провайдера · ${provider}` : "API провайдера";
  return mode || "Нет данных";
};
export const runMode = (run: Run) => modeName(run.snapshot.model?.mode || run.snapshot.mode, run.snapshot.model?.provider);
export const fullDate = new Intl.DateTimeFormat("ru", { dateStyle: "medium", timeStyle: "short" });
export const shortTime = new Intl.DateTimeFormat("ru", { timeStyle: "medium" });
export const duration = (run: Run) => {
  if (!run.started_at || !run.finished_at) return "Нет данных";
  const seconds = (Date.parse(run.finished_at) - Date.parse(run.started_at)) / 1000;
  return `${Math.max(0, seconds).toLocaleString("ru", { maximumFractionDigits: 1 })} с`;
};
