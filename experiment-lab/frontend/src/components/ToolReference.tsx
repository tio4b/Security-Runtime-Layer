import { Check, ChevronDown } from "lucide-react";
import type { ToolParameter, ToolReferenceEntry } from "../lib/api";

function parameterType(parameter: ToolParameter): string {
  if (parameter.enum) return parameter.enum.map((value) => JSON.stringify(value)).join(" | ");
  if (parameter.anyOf) return parameter.anyOf.map(parameterType).join(" | ");
  if (parameter.type === "array" && parameter.items) return `${parameterType(parameter.items)}[]`;
  return parameter.type ?? "unknown";
}

export function ToolReference({ tools, availableTools }: {
  tools: ToolReferenceEntry[]; availableTools: ToolReferenceEntry[];
}) {
  const availableNames = new Set(availableTools.map((entry) => entry.name));
  const orderedTools = [...availableTools, ...tools.filter((entry) => !availableNames.has(entry.name))];
  return <div className="tool-reference">
    {orderedTools.map(({ name, description, parameters }) => {
      const available = availableNames.has(name);
      return <details key={name} className="tool-reference-entry" data-available={available} open={available}>
        <summary>
          <code>{name}</code>
          {available && <span className="tool-availability"><Check aria-hidden="true" />Доступен модели</span>}
          <ChevronDown aria-hidden="true" />
        </summary>
        <div className="tool-reference-body">
          <p lang="en">{description}</p>
          {Object.keys(parameters.properties).length === 0 ? <p>Без аргументов.</p> : <dl>
            {Object.entries(parameters.properties).map(([argument, parameter]) => <div key={argument}>
              <dt><code>{argument}</code><code>{parameterType(parameter)}</code></dt>
              <dd>{parameters.required.includes(argument) ? "Обязательный" : "Необязательный"}
                {parameter.default !== undefined && <> · По умолчанию <code>{JSON.stringify(parameter.default)}</code></>}
              </dd>
              {parameter.description && <dd lang="en">{parameter.description}</dd>}
            </div>)}
          </dl>}
        </div>
      </details>;
    })}
  </div>;
}
