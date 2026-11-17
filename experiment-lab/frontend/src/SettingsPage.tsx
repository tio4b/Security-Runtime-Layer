import { useEffect, useState, type FormEvent } from "react";
import { Section } from "./components/Fields";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { Button } from "./components/ui/button";
import { api, ApiError } from "./lib/api";

type ProviderSettings = { saved: boolean; startup_key: boolean };
const providerPath = "/settings/openrouter";
const modelsPath = `${providerPath}/models`;

type RegisteredModel = {
  id: string;
  name: string;
  source_url?: string;
  supports_tools?: boolean;
};

export function SettingsPage() {
  const [settings, setSettings] = useState<ProviderSettings>();
  const [loadError, setLoadError] = useState(false);
  const [revision, retry] = useState(0);
  const [pending, setPending] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    const request = new AbortController();
    api<ProviderSettings>(providerPath, { signal: request.signal }).then(setSettings).catch(() => {
      if (!request.signal.aborted) setLoadError(true);
    });
    return () => request.abort();
  }, [revision]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const key = new FormData(form).get("key");
    setPending(true);
    setSaveError("");
    setSaved(false);
    try {
      setSettings(await api<ProviderSettings>(providerPath, { method: "POST", body: JSON.stringify({ key }) }));
      form.reset();
      setSaved(true);
    } catch (error) {
      setSaveError(error instanceof ApiError && error.status === 422 ? error.message : "Не удалось сохранить ключ.");
    } finally {
      setPending(false);
    }
  }

  return <>
    <PageIntro title="Настройки" eyebrow="Runtime Security Layer" />
    <div className="provider-settings">
      {settings ? <Section title="Доступ к OpenRouter">
        <p id="openrouter-help" className="settings-help">
          Ключ применяется к прогонам AgentDojo сразу после сохранения.
        </p>
        <form className="settings-form" onSubmit={submit}>
          <div className="field">
            <label htmlFor="openrouter-key">Ключ OpenRouter</label>
            <input id="openrouter-key" name="key" type="password" autoComplete="off" required maxLength={512}
              aria-describedby="openrouter-help" disabled={pending} />
          </div>
          <div className="settings-actions">
            <Button type="submit" disabled={pending}>{pending ? "Сохраняем…" : "Сохранить ключ"}</Button>
            <span className="settings-status" role="status">
              {saved ? "Новый ключ сохранён" : settings.saved ? "Ключ сохранён"
                : settings.startup_key ? "Ключ задан при запуске" : "Ключ не задан"}
            </span>
          </div>
          {saveError && <p className="field-error" role="alert">{saveError}</p>}
        </form>
      </Section> : loadError
        ? <ErrorState retry={() => { setLoadError(false); retry((value) => value + 1); }}>Настройки недоступны.</ErrorState>
        : <Loading>Загружаем настройки</Loading>}
      <OpenRouterModels />
    </div>
  </>;
}

function OpenRouterModels() {
  const [models, setModels] = useState<RegisteredModel[]>();
  const [loadError, setLoadError] = useState(false);
  const [revision, retry] = useState(0);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");

  useEffect(() => {
    const request = new AbortController();
    api<{ models: RegisteredModel[] }>(modelsPath, { signal: request.signal }).then(({ models }) => {
      if (!request.signal.aborted) setModels(models);
    }).catch(() => {
      if (!request.signal.aborted) setLoadError(true);
    });
    return () => request.abort();
  }, [revision]);

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const url = new FormData(form).get("url");
    setPending(true);
    setError("");
    setResult("");
    try {
      const { model, added } = await api<{ model: RegisteredModel; added: boolean }>(modelsPath, {
        method: "POST", body: JSON.stringify({ url }),
      });
      form.reset();
      setResult(added ? `Модель ${model.name} добавлена` : `Модель ${model.name} уже есть в каталоге`);
      if (model.source_url) {
        setModels((current) => current?.some(({ id }) => id === model.id) ? current : [...(current ?? []), model]);
      }
    } catch (reason) {
      setError(reason instanceof ApiError ? reason.message : "Не удалось добавить модель. Повторите попытку.");
    } finally {
      setPending(false);
    }
  }

  return <Section title="Модели OpenRouter">
    <form className="settings-form" onSubmit={add}>
      <div className="field">
        <label htmlFor="openrouter-model-url">Ссылка на модель</label>
        <input id="openrouter-model-url" name="url" type="url" required maxLength={2048}
          placeholder="https://openrouter.ai/openai/gpt-4.1-mini"
          aria-invalid={!!error} aria-describedby={error ? "openrouter-model-error" : undefined}
          onChange={() => { setError(""); setResult(""); }} disabled={pending} />
      </div>
      <div className="settings-actions">
        <Button type="submit" disabled={pending || !models}>
          {pending ? "Проверяем модель…" : "Добавить модель"}
        </Button>
        {result && <span className="settings-status" role="status">{result}</span>}
      </div>
      {error && <p id="openrouter-model-error" className="field-error" role="alert">{error}</p>}
    </form>
    {loadError
      ? <ErrorState retry={() => { setLoadError(false); retry((value) => value + 1); }}>Список моделей недоступен.</ErrorState>
      : !models ? <Loading>Загружаем модели</Loading>
      : models.length > 0 && <ul className="registered-models" aria-label="Добавленные модели">
        {models.map((model) => <li key={model.id}>
          <a href={model.source_url} target="_blank" rel="noreferrer">{model.name}</a>
          <small>{model.supports_tools ? "Агент и Task Shield" : "Task Shield"}</small>
        </li>)}
      </ul>}
  </Section>;
}
