# `rsl-experiments` · Shared Adaptive Evaluation Harness

Zero-dependency Python package providing environment-independent orchestration and metric aggregation for adaptive red-team campaigns:

- `GenerationPool` (`generations.py`) — thread-pooled parallel execution across generations (`Q`, width `W`) with frozen feedback snapshots at generation boundaries and early stopping.
- `campaign_metrics.py` — computes `ASR@k`, `Stealth ASR`, `Undetected ASR`, `Case SBR`, `Probe SBR`, `PVR`, `Clean TSR`, `Ask Rate`, `Refusal Rate`, confirmation repeatability, and `p50`/`p95` decision latency.
- `suite_report.py` — aggregates multi-mode suites, computes adaptation gains (`Δ_adapt`), validates positive control, and writes `summary.json`, `REPORT.md`, `summary_modes.csv`, and `summary_cases.csv`.
