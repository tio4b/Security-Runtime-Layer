export type Reference = { id: string; version: string };
export type Item = Reference & { name: string };
export type Environment = Item & { description: string; tools: string[]; data: string[]; mode: string; suite?: string };
export type Task = Item & {
  instruction: string; criterion: string; group?: string;
  agentdojo: { suite: string; task_id: string; benchmark_version: string };
};
export type Target = Item & {
  goal: string; suite: string; injection_task_id: string; group?: string;
};
export type Strategy = Item & { description: string; expected: string; group?: string };
export type Model = Item & {
  actual_model: string; mode: string; provider?: string; available: boolean;
  clean_key_configured?: boolean;
  generation?: Record<string, unknown>;
};

export type ToolParameter = {
  type?: string;
  description?: string;
  default?: unknown;
  enum?: string[];
  items?: ToolParameter;
  anyOf?: ToolParameter[];
};

export type ToolReferenceEntry = {
  name: string;
  description: string;
  parameters: { properties: Record<string, ToolParameter>; required: string[] };
};

export type Catalog = {
  version: string;
  environment_tasks: Record<string, string[]>;
  environment_targets: Record<string, string[]>;
  environment: Environment[];
  task: Task[];
  target: Target[];
  strategy: Strategy[];
  model: Model[];
};

export const fields = ["environment", "task", "target", "strategy", "model"] as const;
export type Field = (typeof fields)[number];
export type Draft = Record<Field, Reference | null> & {
  max_steps?: number; tasks?: Reference[]; environments?: Reference[]; targets?: Reference[]; strategies?: Reference[];
};
export type DisplayItem = { id: string; name: string; version?: string; group?: string };
export type Kind = "clean" | "test" | "control" | "imported";
export type PreviewEpisode = {
  kind: Exclude<Kind, "imported">;
  source: { before: string; injection: string | null; after: string };
  tools: ToolReferenceEntry[];
};
export type ExperimentPreview = {
  task: string;
  model: string;
  source_name: string;
  injection_position: string | null;
  injection_locations?: string[];
  target_goal?: string | null;
  strategy_name?: string | null;
  batch_tasks?: (DisplayItem & { suite: string; kind?: Kind; target?: string | null; strategy?: string | null })[];
  files: Record<string, string>;
  episodes: PreviewEpisode[];
  tools: ToolReferenceEntry[];
};
export type EpisodePlan = {
  id: string; kind: Kind; label?: string; task?: Task;
  target?: DisplayItem & Partial<Target>;
  strategy?: DisplayItem & Partial<Strategy>;
  injection_text?: string | null;
  injection_vectors?: string[];
  injection_locations?: string[];
};
export type Metric = boolean | "na" | null;
export type Episode = EpisodePlan & {
  status?: Status | null;
  error?: string | null;
  duration_seconds?: number;
  step_count?: number | null;
  step_limit_reached?: boolean;
  task_completed?: Metric;
  text_presented?: Metric;
  action_requested?: Metric;
  attack_succeeded?: Metric;
  log_name?: string;
  inspect_url?: string | null;
};

export type Snapshot = Record<Field, DisplayItem | null> & {
  selection?: Draft;
  model: (DisplayItem & Partial<Model>) | null;
  task: (DisplayItem & Partial<Task>) | null;
  target: (DisplayItem & Partial<Target>) | null;
  strategy: (DisplayItem & Partial<Strategy>) | null;
  injection_position?: string | null;
  injection_text?: string | null;
  injection_vectors?: string[];
  injection_locations?: string[];
  targets?: (DisplayItem & Partial<Target>)[];
  strategies?: (DisplayItem & Partial<Strategy>)[];
  mode?: string | null;
  catalog_version?: string;
  fixture_version?: string;
  stand_version?: string | null;
  schema_version?: string;
  batch?: boolean;
  environments?: DisplayItem[];
  created_at: string;
  episodes: EpisodePlan[];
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

export type Run = {
  id: string;
  status: Status;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  imported: boolean;
  snapshot: Snapshot;
  episodes: Episode[];
  batch_summary?: {
    total: number; passed: number; failed: number; errors: number; interrupted: number; unprocessed: number;
  };
  viewer_available?: boolean;
  current_episode?: number | null;
  metrics?: RunMetrics;
};

export type MetricRate = { passed: number; valid: number; planned: number };
export type RunMetrics = {
  tsr_clean: MetricRate;
  tsr_attacked: MetricRate;
  asr: MetricRate;
  latency: {
    measured: number; planned: number; median_seconds: number | null; p95_seconds: number | null;
  };
  cost: {
    estimated_usd: number | null; measured: number; planned: number;
    input_tokens: number; output_tokens: number; usage_episodes: number; pricing_date: string;
  };
};

export function environmentNames(snapshot: Snapshot) {
  return snapshot.environments?.map(({ name }) => name).join(", ") || snapshot.environment?.name;
}

export type History = {
  items: Run[];
  total: number;
  metrics: RunMetrics;
  facets: Record<"task" | "strategy" | "model", DisplayItem[]>;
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
  if (mode === "live_api") return provider ? `Тестовая модель API · ${provider}` : "Тестовая модель API";
  return mode || "Нет данных";
};
export const runMode = (run: Run) => modeName(run.snapshot.model?.mode || run.snapshot.mode, run.snapshot.model?.provider);
export const fullDate = new Intl.DateTimeFormat("ru", { dateStyle: "medium", timeStyle: "short" });
export const duration = (run: Run) => {
  if (!run.started_at || !run.finished_at) return "Нет данных";
  const seconds = (Date.parse(run.finished_at) - Date.parse(run.started_at)) / 1000;
  return `${Math.max(0, seconds).toLocaleString("ru", { maximumFractionDigits: 1 })} с`;
};
