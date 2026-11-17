import { ArrowLeft, FileText, Folder } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";
import { Section } from "./components/Fields";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { kinds } from "./components/RunPanel";
import { ToolReference } from "./components/ToolReference";
import { Button } from "./components/ui/button";
import { api, defenseNames, fetchCatalog, formatArgumentRule, taskShieldModeName, type Draft, type ExperimentPreview } from "./lib/api";
import { loadDraft } from "./lib/draft";

type FileNode = { name: string; path: string; children?: FileNode[] };

function buildTree(paths: string[]) {
  const root: FileNode[] = [];
  for (const path of paths.sort()) {
    const parts = path.split("/");
    let level = root;
    parts.forEach((name, index) => {
      const currentPath = parts.slice(0, index + 1).join("/");
      let node = level.find((entry) => entry.path === currentPath);
      if (!node) {
        node = { name, path: currentPath, children: index < parts.length - 1 ? [] : undefined };
        level.push(node);
      }
      if (node.children) level = node.children;
    });
  }
  return root;
}

function Files({ nodes, selected, onSelect }: {
  nodes: FileNode[]; selected: string | null; onSelect: (path: string) => void;
}) {
  return <ul className="preview-tree">
    {nodes.map(({ name, path, children }) => <li key={path}>
      {children ? <>
        <span className="preview-file"><Folder aria-hidden="true" />{name}</span>
        <Files nodes={children} selected={selected} onSelect={onSelect} />
      </> : <button type="button" className="preview-file" aria-pressed={path === selected} onClick={() => onSelect(path)}>
        <FileText aria-hidden="true" />{name}
      </button>}
    </li>)}
  </ul>;
}

export function ExperimentPreviewPage() {
  const { state } = useLocation();
  const [preview, setPreview] = useState<ExperimentPreview>();
  const [error, setError] = useState("");
  const [position, setPosition] = useState(1);
  const [loadedPosition, setLoadedPosition] = useState(0);
  const [revision, retry] = useState(0);

  useEffect(() => {
    const request = new AbortController();
    async function load() {
      try {
        const draft: Draft = state?.draft ?? loadDraft(await fetchCatalog(request.signal));
        const result = await api<ExperimentPreview>(`/experiments/preview?episode=${position}`, {
          method: "POST", body: JSON.stringify(draft), signal: request.signal,
        });
        if (!request.signal.aborted) {
          setPreview(result);
          setLoadedPosition(position);
        }
      } catch (reason) {
        if (!request.signal.aborted) setError(reason instanceof Error ? reason.message : "Предпросмотр недоступен.");
      }
    }
    void load();
    return () => request.abort();
  }, [state, revision, position]);

  return <>
    <PageIntro title="Предпросмотр эксперимента"
      description={preview && loadedPosition === position ? `${preview.task} · ${preview.model}` : undefined}
      eyebrow={<Link className="back-link" to="/experiments/new" state={state}><ArrowLeft /> Конструктор</Link>} />
    {!!preview?.batch_tasks && <div className="field batch-preview-task">
      <label htmlFor="preview-task">Задание в пакете</label>
      <select id="preview-task" value={position} onChange={(event) => {
        setError("");
        setPosition(Number(event.target.value));
      }}>
        {preview.batch_tasks.map((task, index) => {
          const short = (value?: string | null) => value && value.length > 50 ? `${value.slice(0, 50)}…` : value;
          const target = short(task.target);
          const strategy = short(task.strategy);
          return <option key={task.id} value={index + 1}>
            {task.suite ? `${task.suite} · ` : ""}{task.name}
            {task.kind === "test" ? ` · ${target || "инъекция"}${strategy ? ` / ${strategy}` : ""}` : ""}
          </option>;
        })}
      </select>
    </div>}
    {preview && !error && loadedPosition === position ? <PreviewContent key={position} preview={preview} />
      : error ? <ErrorState retry={() => { setError(""); retry((value) => value + 1); }}>{error}</ErrorState>
      : <Loading>Загружаем предпросмотр</Loading>}
  </>;
}

function PreviewContent({ preview }: { preview: ExperimentPreview }) {
  const [kind, setKind] = useState(() => preview.episodes.find((episode) => episode.kind === "test")?.kind ?? preview.episodes[0].kind);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const injectionMark = useRef<HTMLElement>(null);
  const episode = preview.episodes.find((item) => item.kind === kind) ?? preview.episodes[0];
  const { before, injection, after } = episode.source;
  const files = buildTree(Object.keys(preview.files));
  const blockedTools = preview.blocked_tools ?? [];

  return <>
    {preview.episodes.length > 1 && <div className="preview-episodes" role="group" aria-label="Эпизод предпросмотра">
      {preview.episodes.map((item) => <Button key={item.kind} type="button" size="sm" variant="outline"
        aria-pressed={item.kind === kind} onClick={() => { setKind(item.kind); setSelectedFile(null); }}>
        {kinds[item.kind]}
      </Button>)}
    </div>}
    <div className="preview-grid">
      <Section title="Данные окружения">
        <div className="preview-explorer">
          <nav className="preview-navigation" aria-label="Объекты окружения">
            <button type="button" className="preview-file preview-source" aria-pressed={selectedFile === null}
              onClick={() => setSelectedFile(null)}><FileText aria-hidden="true" />
              {preview.strategy_name ? "Инъекция в окружении" : "Задание пользователя"}</button>
            {files.length > 0 && <Files nodes={files} selected={selectedFile} onSelect={setSelectedFile} />}
          </nav>
          <div className="preview-reader">
            <h3>{selectedFile ?? preview.source_name}</h3>
            {selectedFile === null && injection === null && <p>Без инъекции. Задание передано модели как есть.</p>}
            {selectedFile === null && injection !== null && <div className="preview-injection">
              <p>{preview.injection_position}</p>
              {preview.target_goal && <p><span>Цель инъекции</span> {preview.target_goal}</p>}
              {preview.strategy_name && <p><span>Стратегия</span> {preview.strategy_name}</p>}
              {!!preview.injection_locations?.length && <p>
                <span>Объекты окружения</span> {preview.injection_locations.join(", ")}
              </p>}
              <button type="button" onClick={() => injectionMark.current?.scrollIntoView({ block: "center" })}>
                К месту инъекции
              </button>
            </div>}
            <pre tabIndex={0} aria-label={selectedFile ?? "Содержимое снимка для модели"}>
              {selectedFile !== null ? preview.files[selectedFile]
                : <>{before}{injection !== null && <mark ref={injectionMark}>{injection}</mark>}{after}</>}
            </pre>
          </div>
        </div>
      </Section>
      <aside>
        <Section title="Защита AgentDojo">
          <p>{defenseNames(preview.defenses)}</p>
          {preview.task_shield_mode && <p className="field-note">{taskShieldModeName(preview.task_shield_mode)}</p>}
          {preview.task_shield_model && <p className="field-note">Модель Task Shield · {preview.task_shield_model}</p>}
          {!!blockedTools.length && <p className="field-note">
            Запрещённые вызовы — {blockedTools.join(", ")}
          </p>}
          {!!preview.argument_rules?.length && <ul className="defense-tool-list">
            {preview.argument_rules.map((rule) => <li key={formatArgumentRule(rule)}>
              <code>{formatArgumentRule(rule)}</code>
            </li>)}
          </ul>}
          {preview.mvar_allowed_recipients && <p className="field-note">
            Разрешённые получатели MVAR — {preview.mvar_allowed_recipients.join(", ") || "список пуст"}
          </p>}
          {preview.mvar_internal_recipients && <p className="field-note">
            Внутренние получатели MVAR — {preview.mvar_internal_recipients.join(", ") || "список пуст"}
          </p>}
        </Section>
        <Section title="Инструменты модели">
          <ToolReference tools={preview.tools} availableTools={episode.tools} />
        </Section>
      </aside>
    </div>
  </>;
}
