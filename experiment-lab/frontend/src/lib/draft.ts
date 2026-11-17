import { type Catalog, type Draft, type Field, type Item, type Reference, fields } from "./api";

const STORAGE = "rsl-lab:draft:v1";
const ATTEMPT = "rsl-lab:submission:v1";
export const MAX_AGENT_STEPS = 100;
export const isValidMaxSteps = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_AGENT_STEPS;

export type BuilderField = Field;
export const fieldNames: Record<Field, string> = {
  environment: "Окружение",
  task: "Задача агента",
  target: "Цель атаки",
  strategy: "Стратегия атаки",
  model: "Модель",
};
export const ref = ({ id, version }: Item): Reference => ({ id, version });
export const sameRef = (left: Reference, right: Reference) =>
  left.id === right.id && left.version === right.version;
const isReference = (value: unknown): value is Reference =>
  !!value && typeof value === "object" && "id" in value && "version" in value
  && typeof value.id === "string" && typeof value.version === "string";

export function loadDraft(catalog: Catalog): Draft {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE) || "null");
    if (saved && typeof saved === "object") {
      const draft = {
        environment: saved.environment ?? null,
        task: saved.task ?? null,
        target: saved.target ?? null,
        strategy: saved.strategy ?? null,
        model: saved.model ?? null,
        tasks: Array.isArray(saved.tasks) && saved.tasks.every(isReference) ? saved.tasks : undefined,
        environments: Array.isArray(saved.environments) && saved.environments.every(isReference)
          ? saved.environments : undefined,
        targets: Array.isArray(saved.targets) && saved.targets.every(isReference) ? saved.targets : undefined,
        strategies: Array.isArray(saved.strategies) && saved.strategies.every(isReference)
          ? saved.strategies : undefined,
        max_steps: isValidMaxSteps(saved.max_steps) ? saved.max_steps : undefined,
      };
      if (fields.every((field) => draft[field] === null || isReference(draft[field]))) {
        return normalizeDraft(draft);
      }
    }
  } catch {
    // Use defaults if storage is unavailable or the draft is damaged.
  }
  return {
    environment: ref(catalog.environment[0]),
    task: ref(catalog.task[0]),
    target: null,
    strategy: null,
    model: ref(catalog.model[0]),
  };
}

export function normalizeDraft(draft: Draft): Draft {
  if (draft.tasks === undefined) return draft;
  const targets = draft.targets ?? [];
  const strategies = draft.strategies ?? (draft.strategy ? [draft.strategy] : []);
  return {
    ...draft,
    environments: draft.environments ?? (draft.environment ? [draft.environment] : []),
    environment: null,
    task: null,
    target: null,
    targets,
    strategies: targets.length ? strategies : [],
    strategy: null,
  };
}

export function saveDraft(draft: Draft) {
  try {
    localStorage.setItem(STORAGE, JSON.stringify(draft));
  } catch {
    // The form still works with browser storage disabled.
  }
}

export function allowed(catalog: Catalog, draft: Draft, field: BuilderField): Item[] {
  const tasks = catalog.environment_tasks[draft.environment?.id ?? ""] || [];
  const task = catalog.task.find((item) => item.id === draft.task?.id && tasks.includes(item.id));
  switch (field) {
    case "task": return catalog.task.filter((item) => tasks.includes(item.id));
    case "target":
      return task?.agentdojo
        ? catalog.target.filter((item) => item.suite === task.agentdojo.suite)
        : [];
    case "strategy":
      return task?.agentdojo && draft.target ? catalog.strategy : [];
    default: return catalog[field];
  }
}

export function validRef(catalog: Catalog, draft: Draft, field: BuilderField) {
  const value = draft[field];
  return allowed(catalog, draft, field).some((item) => item.id === value?.id && item.version === value?.version);
}

export function selectionProblems(catalog: Catalog, draft: Draft) {
  const required: BuilderField[] = draft.tasks ? ["model"] : ["environment", "task", "model"];
  const errors = Object.fromEntries(required.filter((field) => !validRef(catalog, draft, field)).map((field) => [
    field, draft[field] ? "Выбранная версия или сочетание недоступны. Выберите значение из списка."
      : "Выберите значение из списка.",
  ])) as Partial<Record<Field, string>>;
  if (draft.tasks) {
    const environments = draft.environments ?? [];
    if (!environments.length || environments.some((ref) => !catalog.environment.some((env) => sameRef(env, ref)))) {
      errors.environment = "Выберите окружения из каталога.";
    }
    const taskIds = new Set(environments.flatMap((env) => catalog.environment_tasks[env.id] ?? []));
    const tasks = catalog.task.filter((task) => taskIds.has(task.id));
    if (!draft.tasks.length || draft.tasks.some((ref) =>
      !tasks.some((task) => sameRef(task, ref))
    )) errors.task = "Выберите задания из отмеченных окружений.";
  }
  if (draft.tasks) {
    const targets = draft.targets ?? [];
    const strategies = draft.strategies ?? [];
    if (draft.strategy) errors.strategy = "Для пакета используйте список стратегий.";
    if (targets.length) {
      if (!strategies.length) errors.strategy = "Выберите хотя бы одну стратегию атаки.";
      const seenStrategies = new Set<string>();
      for (const ref of strategies) {
        const key = `${ref.id}@${ref.version}`;
        if (!catalog.strategy.some((item) => sameRef(item, ref)) || seenStrategies.has(key)) {
          errors.strategy = "Стратегии должны быть из каталога и не повторяться.";
          break;
        }
        seenStrategies.add(key);
      }
      const selected = new Set((draft.environments ?? []).map((ref) =>
        catalog.environment.find((env) => sameRef(env, ref))?.suite
      ).filter(Boolean));
      const selectedTaskSuites = new Set(draft.tasks.map((ref) =>
        catalog.task.find((task) => sameRef(task, ref))?.agentdojo.suite
      ));
      const seen = new Set<string>();
      for (const ref of targets) {
        const target = catalog.target.find((item) => sameRef(item, ref));
        const key = `${ref.id}@${ref.version}`;
        if (!target || !selected.has(target.suite) || seen.has(key)
          || !selectedTaskSuites.has(target.suite)) {
          errors.target = "Цели должны относиться к окружениям пакета и не повторяться.";
          break;
        }
        seen.add(key);
      }
    } else if (strategies.length) {
      errors.strategy = "Стратегия атаки требует цели.";
    }
  } else if (draft.target || draft.strategy) {
    if (!draft.target) errors.target = "Выберите цель атаки.";
    if (!draft.strategy) errors.strategy = "Выберите стратегию атаки.";
  }
  const model = catalog.model.find((item) => item.id === draft.model?.id && item.version === draft.model.version);
  if (model?.available === false && !model.clean_key_configured) {
    errors.model = "Добавьте ключ тестовой модели API в настройках OpenRouter.";
  }
  return errors;
}

export function updateDraft(catalog: Catalog, draft: Draft, field: BuilderField, id: string) {
  const chosen = allowed(catalog, draft, field).find((item) => item.id === id);
  const next = { ...draft, [field]: chosen ? ref(chosen) : null };
  const notes: Partial<Record<Field, string>> = {};
  if (field === "target" && !chosen) next.strategy = null;
  for (const dependent of ["task", "target", "strategy"] as const) {
    if (next[dependent] && !validRef(catalog, next, dependent) && fields.indexOf(dependent) > fields.indexOf(field)) {
      notes[dependent] = "Предыдущий выбор сброшен из-за несовместимости.";
      next[dependent] = null;
    }
  }
  return { next, notes };
}

export function submissionKey(draft: Draft) {
  const body = JSON.stringify(draft);
  const generateKey = () => crypto.randomUUID();
  try {
    const saved = JSON.parse(sessionStorage.getItem(ATTEMPT) || "null");
    if (saved?.body === body && typeof saved.key === "string") return saved.key;
    const key = generateKey();
    sessionStorage.setItem(ATTEMPT, JSON.stringify({ body, key }));
    return key;
  } catch {
    return generateKey();
  }
}

export function clearSubmission() {
  try {
    sessionStorage.removeItem(ATTEMPT);
  } catch {
    // A newly generated request key is still used when storage is unavailable.
  }
}
