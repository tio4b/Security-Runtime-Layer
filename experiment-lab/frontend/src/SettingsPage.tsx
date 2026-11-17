import { useEffect, useState, type FormEvent } from "react";
import { Section } from "./components/Fields";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { Button } from "./components/ui/button";
import { api, ApiError } from "./lib/api";

type ProviderSettings = { saved: boolean; startup_key: boolean };
const providerPath = "/settings/openrouter";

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
      {settings ? <Section title="Тестовая модель API · OpenRouter">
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
    </div>
  </>;
}
