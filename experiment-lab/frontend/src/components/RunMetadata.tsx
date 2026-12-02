import type { ReactNode } from "react";
import { type Status, statusLabels } from "../lib/api";

export function StatusBadge({ status, label = statusLabels[status] }: { status: Status; label?: string }) {
  return <span className={`status-badge status-${status}`}><i />{label}</span>;
}

export function DataRows({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="data-rows">{rows.map(([label, value]) => (
    <div key={label}><dt>{label}</dt><dd>{value || "Нет данных"}</dd></div>
  ))}</dl>;
}
