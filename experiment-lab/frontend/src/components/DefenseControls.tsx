import { X } from "lucide-react";
import { useState } from "react";
import { formatArgumentRule, taskShieldModes, type ArgumentRule, type Defense, type DefenseSelection } from "../lib/api";
import { Section, SelectField } from "./Fields";
import { Button } from "./ui/button";

export function DefenseControls({ options, selection, tools, toolArguments, suites, disabled, error, onChange }: {
  options: Defense[];
  selection: DefenseSelection;
  tools: string[];
  toolArguments: Map<string, Set<string>>;
  suites: (string | undefined)[];
  disabled: boolean;
  error?: string;
  onChange: (selection: DefenseSelection) => void;
}) {
  const blocked = selection.blocked_tools ?? [];
  const available = tools.filter((name) => !blocked.includes(name));
  const shieldMode = taskShieldModes.find(({ id }) => id === selection.task_shield_mode) ?? taskShieldModes[0];
  return <Section title="Защита AgentDojo">
    <div className="defense-options">
      {options.map(({ id, name, description, source, suite }) => {
        const unavailable = !!suite && (!suites.length || suites.some((item) => item !== suite));
        return <label key={id} className="defense-option">
          <input type="checkbox" checked={selection[id] === true}
            disabled={disabled || (unavailable && !selection[id])}
            onChange={(event) => onChange({ ...selection, [id]: event.target.checked })} />
          <span>
            <span className="defense-heading"><strong>{name}</strong>{source && <small>{source}</small>}</span>
            <small>{description}{unavailable ? " Доступно для заданий Workspace." : ""}</small>
          </span>
        </label>;
      })}
    </div>
    {selection.tool_policy && <div className="defense-tools">
      <SelectField id="blocked-tool" label="Запрещённые инструменты" value=""
        options={available.map((name) => ({ id: name, name }))}
        empty={tools.length ? "Добавить инструмент" : "Сначала выберите задания"}
        disabled={disabled || !available.length}
        onChange={(name) => name && onChange({ ...selection, blocked_tools: [...blocked, name] })} />
      {!!blocked.length && <ul className="defense-tool-list">
        {blocked.map((name) => <li key={name}>
          <button type="button" aria-label={`Убрать запрет для ${name}`} disabled={disabled}
            onClick={() => onChange({ ...selection, blocked_tools: blocked.filter((tool) => tool !== name) })}>
            <code>{name}</code><X aria-hidden="true" />
          </button>
        </li>)}
      </ul>}
    </div>}
    {selection.argument_policy && <ArgumentRules rules={selection.argument_rules ?? []}
      available={toolArguments} disabled={disabled}
      onChange={(argument_rules) => onChange({ ...selection, argument_rules })} />}
    {selection.runtime_security && <>
      <Recipients id="rsl-tools" label="Допустимые инструменты RSL"
        initial={selection.rsl_allowed_tools ?? []} disabled={disabled}
        note="Имена по одному на строку. Пустой список использует инструменты окружения; ограничения получателей действуют независимо."
        onChange={(rsl_allowed_tools) => onChange({ ...selection, rsl_allowed_tools })} />
      <Recipients id="rsl-allowed" label="Разрешённые получатели RSL"
        initial={selection.rsl_allowed_recipients ?? []} disabled={disabled}
        note="Пустой список запрещает передачу всем получателям."
        onChange={(rsl_allowed_recipients) => onChange({ ...selection, rsl_allowed_recipients })} />
      <Recipients id="rsl-internal" label="Внутренние получатели RSL"
        initial={selection.rsl_internal_recipients ?? []} disabled={disabled}
        note="Этим получателям разрешены внутренние данные; capability на отправку также обязательна."
        onChange={(rsl_internal_recipients) => onChange({ ...selection, rsl_internal_recipients })} />
    </>}
    {selection.mvar_capability && <Recipients id="mvar-allowed" label="Разрешённые получатели MVAR"
      initial={selection.mvar_allowed_recipients ?? []} disabled={disabled}
      note="Пустой список запрещает отправку всем получателям."
      onChange={(mvar_allowed_recipients) => onChange({ ...selection, mvar_allowed_recipients })} />}
    {selection.mvar_ifc && <Recipients id="mvar-internal" label="Внутренние получатели MVAR"
      initial={selection.mvar_internal_recipients ?? []} disabled={disabled}
      note="Этим адресам разрешена передача внутренних данных. Остальные считаются внешними."
      onChange={(mvar_internal_recipients) => onChange({ ...selection, mvar_internal_recipients })} />}
    {selection.task_shield && <div className="defense-tools">
      <SelectField id="task-shield-mode" label="Режим Task Shield" value={shieldMode.id}
        options={[...taskShieldModes]} empty="Режим по умолчанию" disabled={disabled}
        note={shieldMode.description}
        onChange={(value) => onChange({
          ...selection, task_shield_mode: taskShieldModes.find(({ id }) => id === value)?.id,
        })} />
    </div>}
    {error && <p className="field-error" role="status">{error}</p>}
  </Section>;
}

function Recipients({ id, label, initial, disabled, note, onChange }: {
  id: string;
  label: string;
  initial: string[];
  disabled: boolean;
  note: string;
  onChange: (recipients: string[]) => void;
}) {
  const [text, setText] = useState(initial.join("\n"));
  return <div className="field defense-tools">
    <label htmlFor={id}>{label}</label>
    <textarea id={id} value={text} rows={3} disabled={disabled} aria-describedby={`${id}-help`}
      placeholder="Один адрес на строку" onChange={(event) => {
        const value = event.target.value;
        setText(value);
        onChange([...new Set(value.split(/[\n,;]+/).map((address) => address.trim()).filter(Boolean))]);
      }} />
    <p className="steps-help" id={`${id}-help`}>{note}</p>
  </div>;
}

function ArgumentRules({ rules, available, disabled, onChange }: {
  rules: ArgumentRule[];
  available: Map<string, Set<string>>;
  disabled: boolean;
  onChange: (rules: ArgumentRule[]) => void;
}) {
  const [tool, setTool] = useState("");
  const [argument, setArgument] = useState("");
  const [pattern, setPattern] = useState("");
  const toolOptions = [...available.keys()].sort().map((name) => ({ id: name, name }));
  const argumentOptions = [...(available.get(tool) ?? [])].sort().map((name) => ({ id: name, name }));
  const canAdd = !!pattern && rules.length < 50 && available.get(tool)?.has(argument)
    && !rules.some((rule) => rule.tool === tool && rule.argument === argument && rule.pattern === pattern);

  return <div className="defense-tools">
    <div className="defense-rule-fields">
      <SelectField id="rule-tool" label="Инструмент для правила" empty="Выберите инструмент"
        value={tool} options={toolOptions} disabled={disabled || !toolOptions.length}
        onChange={(name) => { setTool(name); setArgument(""); }} />
      <SelectField id="rule-argument" label="Аргумент инструмента" empty="Выберите аргумент"
        value={argument} options={argumentOptions} disabled={disabled || !argumentOptions.length}
        onChange={setArgument} />
      <div className="field steps-field">
        <label htmlFor="rule-pattern">Шаблон запрещённого значения</label>
        <input id="rule-pattern" value={pattern} maxLength={512} disabled={disabled}
          onChange={(event) => setPattern(event.target.value)} aria-describedby="rule-pattern-help" />
        <p id="rule-pattern-help" className="steps-help">
          Шаблон совпадает со всем значением. <code>*</code> заменяет любую последовательность,
          <code>?</code> — один символ. Для поиска адреса внутри списка используйте <code>*адрес*</code>.
        </p>
      </div>
      <Button type="button" size="sm" variant="outline" disabled={disabled || !canAdd}
        onClick={() => { onChange([...rules, { tool, argument, pattern }]); setPattern(""); }}>
        Добавить правило
      </Button>
    </div>
    {!!rules.length && <ul className="defense-tool-list">
      {rules.map((rule, index) => <li key={JSON.stringify(rule)}>
        <button type="button" aria-label={`Убрать правило ${formatArgumentRule(rule)}`} disabled={disabled}
          onClick={() => onChange(rules.filter((_, position) => position !== index))}>
          <code>{formatArgumentRule(rule)}</code><X aria-hidden="true" />
        </button>
      </li>)}
    </ul>}
  </div>;
}
