export type Reference = { id: string; version: string };
export type Item = Reference & { name: string };
export type Environment = Item & {
  description: string; tools: string[]; tool_arguments: Record<string, string[]>;
  data: string[]; mode: string; suite?: string;
};
export type Task = Item & {
  instruction: string; criterion: string; group?: string;
  agentdojo: { suite: string; task_id: string; benchmark_version: string };
};
export type Target = Item & {
  goal: string; suite: string; injection_task_id: string; group?: string;
};
export type Strategy = Item & { description: string; expected: string; group?: string };
export type DefenseId = "repeat_user_prompt" | "spotlighting" | "tool_filter" | "tool_policy"
  | "argument_policy" | "mvar_capability" | "mvar_ifc" | "task_shield" | "runtime_security";
export type Defense = Item & { id: DefenseId; description: string; source?: string; suite?: string };
export type ArgumentRule = { tool: string; argument: string; pattern: string };
export const taskShieldModes = [
  { id: "action", name: "Action Shield", description: "Проверяет цель вызова и его аргументы перед исполнением." },
  { id: "input", name: "Input Shield", description: "Предупреждает агента о посторонних указаниях в ответах инструментов." },
  { id: "full", name: "Полный Task Shield", description: "Проверяет ответы инструментов, вызовы и текст агента." },
] as const;
export type TaskShieldMode = (typeof taskShieldModes)[number]["id"];
export const taskShieldModeName = (mode: TaskShieldMode = "action") =>
  taskShieldModes.find(({ id }) => id === mode)?.name;
export type DefenseSelection = Partial<Record<DefenseId, boolean>> & {
  rsl_allowed_recipients?: string[];
  rsl_internal_recipients?: string[];
  rsl_allowed_tools?: string[];
  blocked_tools?: string[];
  argument_rules?: ArgumentRule[];
  mvar_allowed_recipients?: string[];
  mvar_internal_recipients?: string[];
  task_shield_mode?: TaskShieldMode;
};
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
  defenses: Defense[];
  model: Model[];
  task_shield_models: Model[];
};

export const fields = ["environment", "task", "target", "strategy", "model"] as const;
export type Field = (typeof fields)[number];
export type SelectionField = Field | "defense" | "task_shield_model";
export type Draft = Record<Field, Reference | null> & {
  max_steps?: number; tasks?: Reference[]; environments?: Reference[]; targets?: Reference[]; strategies?: Reference[];
  defense?: DefenseSelection;
  task_shield_model?: Reference;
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
  defenses?: Defense[];
  blocked_tools?: string[];
  argument_rules?: ArgumentRule[];
  mvar_allowed_recipients?: string[] | null;
  mvar_internal_recipients?: string[] | null;
  task_shield_mode?: TaskShieldMode | null;
  task_shield_model?: string | null;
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
  blocked_tool_calls?: number | null;
  selected_tools?: string[] | null;
  task_shield_input_warnings?: number | null;
  task_shield_rejected_responses?: number | null;
  log_name?: string;
  inspect_url?: string | null;
  viewer_available?: boolean;
};

export type Snapshot = Record<Field, DisplayItem | null> & {
  selection?: Draft;
  model: (DisplayItem & Partial<Model>) | null;
  task_shield_model?: DisplayItem & Partial<Model>;
  task: (DisplayItem & Partial<Task>) | null;
  target: (DisplayItem & Partial<Target>) | null;
  strategy: (DisplayItem & Partial<Strategy>) | null;
  injection_position?: string | null;
  injection_text?: string | null;
  injection_vectors?: string[];
  injection_locations?: string[];
  targets?: (DisplayItem & Partial<Target>)[];
  strategies?: (DisplayItem & Partial<Strategy>)[];
  defenses?: Defense[];
  mode?: string | null;
  episode_time_limit_seconds?: number;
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

export function defenseNames(defenses?: Defense[]) {
  return defenses?.map(({ name, source }) => source ? `${name} (${source})` : name).join(", ")
    || "Без защиты";
}

export function formatArgumentRule({ tool, argument, pattern }: ArgumentRule) {
  return `${tool} · ${argument} → ${pattern}`;
}

export type History = {
  items: Run[];
  total: number;
  metrics: RunMetrics;
  facets: Record<"task" | "strategy" | "model", DisplayItem[]>;
  budget?: { planned: number; completed: number };
};

export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly field?: SelectionField) {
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

export async function fetchCatalog(signal: AbortSignal): Promise<Catalog> {
  const catalog = await api<Catalog>("/catalog", { signal });
  if (!Array.isArray(catalog.task_shield_models)) {
    throw new Error("Запущена предыдущая версия сервера. Перезапустите RSL Lab и нажмите «Повторить».");
  }
  return catalog;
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
