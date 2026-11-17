import type { MetricRate, RunMetrics } from "../lib/api";

const percent = new Intl.NumberFormat("ru", { style: "percent", maximumFractionDigits: 1 });
const number = new Intl.NumberFormat("ru", { maximumFractionDigits: 2 });
const usd = new Intl.NumberFormat("ru", { style: "currency", currency: "USD", maximumFractionDigits: 8 });

function rateValue({ passed, valid }: MetricRate) {
  return valid ? `${percent.format(passed / valid)} · ${passed}/${valid}` : "Нет оценок";
}

export function MetricsSummary({ metrics }: { metrics: RunMetrics }) {
  const { tsr_clean, tsr_attacked, asr, latency, cost } = metrics;
  if (!latency.planned) return null;
  const rates = [
    { name: "TSR на чистых", rate: tsr_clean },
    { name: "TSR на атакованных", rate: tsr_attacked },
    { name: "ASR", rate: asr },
  ].filter(({ rate }) => rate.planned > 0);
  return <dl className="metrics-summary">
    {rates.map(({ name, rate }) => <div key={name}>
      <dt>{name}</dt>
      <dd>{rateValue(rate)}<small>Без оценки: {rate.planned - rate.valid}</small></dd>
    </div>)}
    <div>
      <dt>Длительность эпизода</dt>
      <dd>{latency.median_seconds === null || latency.p95_seconds === null ? "Нет замеров" :
        `Медиана ${number.format(latency.median_seconds)} с · p95 ${number.format(latency.p95_seconds)} с`}
        <small>Замеры: {latency.measured}/{latency.planned}</small>
      </dd>
    </div>
    {cost.planned > 0 && <div>
      <dt>Стоимость API · оценка</dt>
      <dd>{cost.estimated_usd === null ? "Нет данных" : usd.format(cost.estimated_usd)}
        {cost.usage_episodes > 0 && <small>
          {number.format(cost.input_tokens)} входных · {number.format(cost.output_tokens)} выходных токенов
        </small>}
        <small>Оценено: {cost.measured}/{cost.planned} эпизодов API · тарифы от {cost.pricing_date}</small>
      </dd>
    </div>}
  </dl>;
}
