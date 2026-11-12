import { ChevronDown, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { DisplayItem, Reference } from "../lib/api";
import { Card } from "./ui/card";

export function Section({ title, icon: Icon, children }: { title: string; icon: LucideIcon; children: ReactNode }) {
  return <Card className="section-card">
    <h2 className="section-title"><span className="section-icon"><Icon /></span>{title}</h2>
    {children}
  </Card>;
}

export function SelectField({ id, label, value, options, empty, note, invalid, disabled, onChange }: {
  id: string; label: string; value: string; options: DisplayItem[]; empty: string;
  note?: string; invalid?: boolean; disabled?: boolean; onChange: (value: string) => void;
}) {
  const unavailable = !!value && !options.some((option) => option.id === value);
  const groups = new Map<string, DisplayItem[]>();
  for (const option of options) {
    const key = option.group || "";
    const group = groups.get(key);
    if (group) group.push(option);
    else groups.set(key, [option]);
  }
  return <div className="field">
    <label htmlFor={id}>{label}</label>
    <div className="select-wrap">
      <select id={id} value={value} onChange={(event) => onChange(event.target.value)}
        aria-describedby={note ? `${id}-note` : undefined}
        aria-invalid={invalid || undefined} disabled={disabled}>
        <option value="">{empty}</option>
        {unavailable && <option value={value} disabled>{value} · недоступно</option>}
        {[...groups].map(([name, group]) => {
          const items = group.map((option) => <option key={option.id} value={option.id}>{option.name}</option>);
          return name ? <optgroup key={name} label={name}>{items}</optgroup> : items;
        })}
      </select>
      <ChevronDown aria-hidden="true" />
    </div>
    {note && <p className={invalid ? "field-error" : "field-note"} id={`${id}-note`}>{note}</p>}
  </div>;
}

export function selectValue(value: Reference | null, options: DisplayItem[]) {
  if (!value) return "";
  return options.some((option) => option.id === value.id && option.version !== value.version)
    ? `${value.id} @ ${value.version}` : value.id;
}
