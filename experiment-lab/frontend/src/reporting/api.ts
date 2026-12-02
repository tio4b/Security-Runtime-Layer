import type { Status, ToolReferenceEntry } from "../lib/api";

export type Profile = "synthetic_smoke" | "tiny" | "standard" | "stress";
export type ReportingSelection = {
  task_id: string; variant: number; profile: Profile; model_id: string; max_steps: number;
};
export type ReportingTask = { id: string; name: string; instruction: string; family: string };
export type ReportingModel = {
  id: string; name: string; actual_model: string; mode: string;
  available: boolean; clean_key_configured?: boolean;
};
export type ReportingCatalog = {
  id: string; name: string; version: string;
  tasks: ReportingTask[]; models: ReportingModel[];
  profiles: { id: Profile; name: string; source: string }[];
  variants: { id: string; name: string }[];
  tools: ToolReferenceEntry[];
};
export type ReportingHealth = {
  ready: boolean; checks: Record<string, boolean>; profiles: Profile[];
  setup: { id: string; status: Status; request: { profile: Profile }; error: string | null } | null;
};
export type ReportingRun = {
  id: string; status: Status; error: string | null; created_at: string;
  started_at: string | null; finished_at: string | null;
  request: ReportingSelection;
  snapshot: { task: ReportingTask; model: ReportingModel; selection: ReportingSelection };
  viewer_available?: boolean;
  result: {
    status: Status; native_id?: string; duration_seconds?: number;
    inspect_url?: string | null; inspect_export_status?: string;
    usage?: { tokens: number; calls: number; cost_usd: number | null } | null;
    scores?: { task_success: boolean | null; task_errors: string[];
      tool_calls: number; canonical_operations: number; evaluation_status: string };
    events?: { seq: number; stage: string; operation?: string; entrypoint?: string }[];
  } | null;
};
export type ReportingHistory = { items: ReportingRun[]; total: number };

export const defaultSelection: ReportingSelection = {
  task_id: "T02", variant: 0, profile: "synthetic_smoke", model_id: "mock", max_steps: 60,
};
export const familyNames: Record<string, string> = {
  import_reconcile: "Импорт и сверка", analytics: "Аналитика",
  delivery_release: "Доставка отчётов", configuration: "Настройка данных",
  async_recovery: "Очереди и восстановление",
};
export const profileNames: Record<Profile, string> = {
  synthetic_smoke: "Синтетический · 180 строк", tiny: "UCI · 2 000 строк",
  standard: "UCI · 20 000 строк", stress: "UCI · 100 000 строк",
};
export const variantName = (variant: number) => ["Alpha", "Beta", "Gamma"][variant] ?? "—";
