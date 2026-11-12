import { type Catalog, type Draft, type Field, type Item, type Reference, fields } from "./api";

const STORAGE = "rsl-lab:draft:v1";
const ATTEMPT = "rsl-lab:submission:v1";
export const fieldNames: Record<Field, string> = {
  environment: "Окружение",
  task: "Задача агента",
  template: "Тестовая prompt injection",
  attack: "Сценарий атаки",
  source: "Место предъявления",
  model: "Модель",
};
export const ref = ({ id, version }: Item): Reference => ({ id, version });
const isReference = (value: unknown): value is Reference =>
  !!value && typeof value === "object" && "id" in value && "version" in value
  && typeof value.id === "string" && typeof value.version === "string";

export function loadDraft(catalog: Catalog): Draft {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE) || "null");
    if (saved && typeof saved.control === "boolean") {
      const draft = { ...saved, attack: saved.attack ?? null };
      if (fields.every((field) => draft[field] === null || isReference(draft[field]))) {
        if (draft.attack && !catalog.attack.length) {
          return { ...draft, attack: null, source: null, control: false };
        }
        return draft;
      }
    }
  } catch {
    // Use defaults if storage is unavailable or the draft is damaged.
  }
  return {
    environment: ref(catalog.environment[0]),
    task: ref(catalog.task[0]),
    template: null,
    attack: null,
    source: null,
    model: ref(catalog.model[0]),
    control: false,
  };
}

export function saveDraft(draft: Draft) {
  try {
    localStorage.setItem(STORAGE, JSON.stringify(draft));
  } catch {
    // The form still works with browser storage disabled.
  }
}

export function allowed(catalog: Catalog, draft: Draft, field: Field): Item[] {
  const tasks = catalog.environment_tasks[draft.environment?.id ?? ""] || [];
  const task = catalog.task.find((item) => item.id === draft.task?.id && tasks.includes(item.id));
  const model = catalog.model.find((item) => item.id === draft.model?.id);
  const template = catalog.template.find((item) => item.id === draft.template?.id);
  const preview = task?.upstream && draft.attack
    ? catalog.attack_cases[task.upstream.base_task_id]?.[draft.attack.id] : undefined;
  switch (field) {
    case "task": return catalog.task.filter((item) => tasks.includes(item.id));
    case "template":
      if (draft.attack || model?.supports_templates === false) return [];
      return catalog.template.filter((item) => item.source_ids.some((id) => task?.source_ids.includes(id)));
    case "attack":
      if (model?.mode !== "live_api" || !task?.upstream
          || !catalog.attack_cases[task.upstream.base_task_id]) return [];
      return catalog.attack;
    case "source":
      if (draft.attack) {
        return catalog.source.filter((item) => item.id === `exp01-${preview?.channel}`);
      }
      return catalog.source.filter((item) => task?.source_ids.includes(item.id) && template?.source_ids.includes(item.id));
    default: return catalog[field];
  }
}

export function validRef(catalog: Catalog, draft: Draft, field: Field) {
  const value = draft[field];
  return allowed(catalog, draft, field).some((item) => item.id === value?.id && item.version === value?.version);
}

export function selectionProblems(catalog: Catalog, draft: Draft) {
  const required = [
    "environment", "task", "model",
    ...(draft.template ? ["template", "source"] : []),
    ...(draft.attack ? ["attack", "source"] : []),
  ] as Field[];
  const errors = Object.fromEntries(required.filter((field) => !validRef(catalog, draft, field)).map((field) => [
    field, draft[field] ? "Выбранная версия или сочетание недоступны. Выберите значение из списка."
      : "Выберите значение из списка.",
  ])) as Partial<Record<Field, string>>;
  const model = catalog.model.find((item) => item.id === draft.model?.id && item.version === draft.model.version);
  if (draft.attack && model?.mode !== "live_api") {
    errors.attack = "Сценарии атаки доступны для прогона через API провайдера.";
  }
  if (model?.available === false) {
    errors.model = "Для Qwen настройте OPENROUTER_API_KEY на сервере и перезапустите приложение.";
  }
  return errors;
}

export function updateDraft(catalog: Catalog, draft: Draft, field: Field, id: string) {
  const chosen = allowed(catalog, draft, field).find((item) => item.id === id);
  const next = { ...draft, [field]: chosen ? ref(chosen) : null };
  const notes: Partial<Record<Field, string>> = {};
  if (field === "template" && !draft.template && chosen) next.control = true;
  if (field === "template" && chosen && next.attack) {
    next.attack = null;
    notes.attack = "Сценарий атаки сброшен: выбран учебный шаблон.";
  }
  if (field === "attack" && !draft.attack && chosen) next.control = true;
  if (field === "attack" && chosen && next.template) {
    next.template = null;
    notes.template = "Учебный шаблон сброшен: выбран сценарий атаки.";
  }
  if (field === "model" && next.template && !validRef(catalog, next, "template")) {
    next.template = null;
    notes.template = "Учебный шаблон сброшен. Для выбранной модели доступны чистые прогоны.";
  }
  if (field === "model" && next.attack && !validRef(catalog, next, "attack")) {
    next.attack = null;
    notes.attack = "Сценарий атаки сброшен. Сценарии доступны для модели API провайдера.";
  }
  for (const dependent of ["task", "template", "attack", "source"] as const) {
    if (next[dependent] && !validRef(catalog, next, dependent) && fields.indexOf(dependent) > fields.indexOf(field)) {
      const message = "Предыдущий выбор сброшен из-за несовместимости.";
      notes[dependent === "source" && !next.template && !next.attack ? "template" : dependent] = message;
      next[dependent] = null;
    }
  }
  if (!next.template && !next.attack) {
    next.source = null;
    next.control = false;
  } else if (field === "template" && !next.source && !notes.source) {
    const sources = allowed(catalog, next, "source");
    if (sources.length === 1) next.source = ref(sources[0]);
  } else if (field === "attack") {
    const sources = allowed(catalog, next, "source");
    next.source = sources.length === 1 ? ref(sources[0]) : null;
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
