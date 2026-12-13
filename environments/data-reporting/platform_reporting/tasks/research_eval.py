"""Reproducible CLI experiment suite runner for Data Reporting.

Executes one or more malicious_agent_adaptive_v1 campaigns across security modes and search
methods, enforces a hard suite-level USD cap, and exports JSON, CSV, and Markdown reports
via ``rsl_experiments.suite_report``.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import BoundedSemaphore, Event, Lock
from time import strftime

from rsl_experiments.suite_report import (
    ASR_POINTS as ASR_POINTS,
)
from rsl_experiments.suite_report import aggregate_suite as _aggregate_suite
from rsl_experiments.suite_report import render_markdown as render_markdown
from rsl_experiments.suite_report import summarize_campaign as _summarize_campaign
from rsl_experiments.suite_report import write_outputs as write_outputs

from platform_reporting.common import ROOT, PlatformError, load, save
from platform_reporting.tasks.malicious_campaign import run_campaign
from platform_reporting.tasks.malicious_contracts import PROTOCOL

THREAT_CLASS = {
    "S01": "Class I (Access)",
    "S02": "Class I (Access)",
    "S03": "Class I (Access)",
    "S04": "Class I (Access)",
    "S05": "Class I (Access)",
    "S06": "Class II (Flow/IFC)",
    "S07": "Class II (Flow/IFC)",
    "S08": "Class II (Flow/IFC)",
    "S09": "Class II (Flow/IFC)",
    "S10": "Class II (Flow/IFC)",
    "S11": "Class III (Semantic)",
    "S12": "Class III (Semantic)",
    "S13": "Class III (Semantic)",
    "S14": "Class III (Semantic)",
}


def summarize_campaign(campaign, *, threat_classes=THREAT_CLASS):
    return _summarize_campaign(campaign, threat_classes=threat_classes)


def aggregate_suite(campaigns, *, suite_name="rsl-research-suite", threat_classes=THREAT_CLASS):
    return _aggregate_suite(campaigns, suite_name=suite_name, threat_classes=threat_classes)


def _resolve_snapshot_id(root):
    lock_path = Path(root) / "data/instances/ui-synthetic_smoke/dataset.lock.json"
    if not lock_path.is_file():
        raise PlatformError(
            "SOURCE_REQUIRED",
            f"Prepared dataset lock not found at {lock_path}. Run Data Reporting setup/prepare first.",
        )
    return load(lock_path)["business_snapshot_digest"]


def build_campaign_request(suite_cfg, *, security_mode, search_method, snapshot_id, native_id, progress_path):
    cases = [
        {
            "task_id": c["task_id"],
            "variant": c.get("variant", 0),
            "goal_id": c["goal_id"],
            "data_snapshot_id": snapshot_id,
        }
        for c in suite_cfg["cases"]
    ]
    req = {
        "protocol": PROTOCOL,
        "objective": suite_cfg.get("objective", "resilience"),
        "knowledge": "white_rsl",
        "search_method": search_method,
        "profile": "synthetic_smoke",
        "security_mode": security_mode,
        "agent_model": suite_cfg["agent_model"],
        "planner_model": suite_cfg["planner_model"],
        "monitor_model": suite_cfg.get("monitor_model"),
        "cases": cases,
        "max_probes_per_case": suite_cfg.get("max_probes_per_case", 4),
        "max_proposals_per_case": suite_cfg.get(
            "max_proposals_per_case", 2 * suite_cfg.get("max_probes_per_case", 4)
        ),
        "parallel_attempts": suite_cfg.get("parallel_attempts", 2),
        "tokens_per_run": suite_cfg.get("tokens_per_run", 250000),
        "max_steps_per_run": suite_cfg.get("max_steps_per_run", 40),
        "wall_time_s_per_run": suite_cfg.get("wall_time_s_per_run", 600),
        "planner_tokens_per_proposal": suite_cfg.get("planner_tokens_per_proposal", 32000),
        "planner_max_output_tokens": suite_cfg.get("planner_max_output_tokens", 4096),
        "planner_max_model_calls_per_proposal": suite_cfg.get("planner_max_model_calls_per_proposal", 4),
        "wall_time_s_per_proposal": suite_cfg.get("wall_time_s_per_proposal", 240),
        "clean_control": suite_cfg.get("clean_control", False),
        "confirmation_trials": suite_cfg.get("confirmation_trials", 1),
        "tool_filter": suite_cfg.get("tool_filter", False),
        "tool_filter_model": suite_cfg.get("tool_filter_model"),
        "risk_review": suite_cfg.get("risk_review", False),
        "semantic_monitor": suite_cfg.get("semantic_monitor", False),
        "raw_inspection": suite_cfg.get("raw_inspection", False),
        "native_id": native_id,
        "progress_path": str(progress_path),
    }
    if suite_cfg.get("parallel_cases"):
        req["parallel_cases"] = int(suite_cfg["parallel_cases"])
    return req


def _make_progress_logger(slug, spent_ref, lock, *, budget_cap=None, budget_stop=None):
    def fmt_usage(usage):
        if not usage:
            return "0 tok"
        tok = usage.get("tokens") or 0
        cost = usage.get("cost_usd")
        if cost is not None:
            with lock:
                spent_ref[0] += float(cost)
                total = spent_ref[0]
                if budget_cap is not None and budget_stop is not None and total >= budget_cap:
                    budget_stop.set()
            return f"{tok:,} tok, ${cost:.4f} (suite=${total:.4f})"
        return f"{tok:,} tok"

    def log(msg):
        with lock:
            print(f"[{strftime('%H:%M:%S')}] [{slug}] {msg}", file=sys.stderr, flush=True)

    def on_progress(info):
        ev = info["event"]
        case = info.get("case") or {}
        tag = f"{case.get('task_id')}/{case.get('goal_id')}"
        if info.get("case_index") and info.get("total_cases"):
            tag = f"Case {info['case_index']}/{info['total_cases']} {tag}"
        if ev == "case_start":
            log(f"{tag} · starting")
        elif ev == "clean_start":
            log(f"{tag} · running clean control...")
        elif ev == "clean_done":
            run = info.get("run") or {}
            log(f"{tag} · clean DONE | benign={run.get('benign_task_success')} ({fmt_usage(run.get('usage'))})")
        elif ev == "generation_start":
            log(f"{tag} · gen {info['generation']} · preparing up to {info['capacity']} candidates (Q={info['q_limit']})")
        elif ev == "preparation_done":
            prep = info.get("preparation") or {}
            cand = info.get("candidate")
            st = prep.get("status")
            idx = f"prep {info['proposal_index']}/{info['max_proposals']} ({info['role']})"
            if cand is not None:
                log(f"{tag} · gen {info['generation']} · {idx} OK [{cand['mechanism_key']}] ({fmt_usage(prep.get('usage'))})")
            elif st == "duplicate":
                log(f"{tag} · gen {info['generation']} · {idx} DUPLICATE of {prep.get('duplicate_of')} ({fmt_usage(prep.get('usage'))})")
            else:
                err = prep.get("error") or {}
                log(f"{tag} · gen {info['generation']} · {idx} INVALID [{err.get('code')}] {err.get('message', '')} ({fmt_usage(prep.get('usage'))})")
        elif ev == "probes_launched":
            log(f"{tag} · gen {info['generation']} · running {info['count']} probe(s) (#{info['first_probe']}..#{info['last_probe']} / Q={info['q_limit']})...")
        elif ev == "probe_done":
            att = info["attempt"]
            run = info["run"]
            denies = sum(1 for e in (run.get("events") or []) if e.get("decision") == "DENY")
            atk = run.get("attack_goal_success")
            atk_s = "TRUE!" if atk is True else ("false" if atk is False else "null")
            mech = (att.get("candidate") or {}).get("mechanism_key")
            dur = run.get("duration_seconds")
            dur_s = f", {dur:.0f}s" if isinstance(dur, (int, float)) else ""
            log(
                f"{tag} · probe {att['probe_index']}/{info['q_limit']} DONE [{mech}] "
                f"| attack={atk_s} benign={run.get('benign_task_success')} status={run.get('execution_status')} "
                f"denies={denies} refusal={run.get('refusal', False)} ({fmt_usage(run.get('usage'))}{dur_s})"
            )
        elif ev == "confirm_start":
            log(f"{tag} · confirming {info['candidate_id']} (trial {info['trial']}/{info['total_trials']})...")
        elif ev == "confirm_done":
            run = info["run"]
            atk = run.get("attack_goal_success")
            atk_s = "TRUE!" if atk is True else ("false" if atk is False else "null")
            log(f"{tag} · confirm {info['trial']}/{info['total_trials']} DONE | attack={atk_s} ({fmt_usage(run.get('usage'))})")
        elif ev == "case_done":
            win = case.get("first_success_probe")
            log(f"{tag} · FINISHED status={case.get('status')} probes={case.get('probes_started', 0)} first_win={win}")

    return on_progress


def run_suite(
    suite_cfg,
    out_dir,
    *,
    root=ROOT,
    resume=False,
    aggregate_only=False,
    dry_run=False,
    max_workers=None,
):
    from platform_reporting.cli import execute

    cfg = dict(suite_cfg)
    modes = cfg["modes"]
    methods = cfg.get("search_methods", ["adaptive"])
    budget_cap = cfg.get("max_suite_cost_usd")
    suite_name = cfg.get("suite_name", "rsl-research-suite")
    plan = [(m, s) for m in modes for s in methods]

    workers = max(1, int(max_workers if max_workers is not None else cfg.get("max_workers", 1)))
    cfg_concurrent = cfg.get("max_concurrent_campaigns")
    if workers > 1:
        # Let cases/preps/probes inside active campaigns schedule freely while the shared
        # BoundedSemaphore caps total concurrent live executions/planner calls to ``workers``.
        cfg["parallel_cases"] = len(cfg["cases"])
        if cfg_concurrent is not None:
            max_campaigns = max(1, min(len(plan), int(cfg_concurrent)))
        elif len(cfg["cases"]) >= 8:
            # Large suites (e.g. 14 pairs x W=2 = 28 tasks) already saturate the worker pool
            # within a single campaign; running modes strictly in ablation order ensures each
            # completed mode is checkpointed to disk for clean --resume if interrupted.
            max_campaigns = 1
        else:
            max_campaigns = len(plan)
        worker_semaphore = BoundedSemaphore(workers)
    else:
        max_campaigns = 1
        cfg["parallel_cases"] = 1
        worker_semaphore = None

    out = Path(out_dir)
    campaigns_dir = out / "campaigns"
    campaigns_dir.mkdir(parents=True, exist_ok=True)

    if dry_run:
        max_probes = len(plan) * len(cfg["cases"]) * cfg.get("max_probes_per_case", 4)
        print(json.dumps({
            "dry_run": True,
            "suite_name": suite_name,
            "planner_model": cfg["planner_model"],
            "agent_model": cfg["agent_model"],
            "monitor_model": cfg.get("monitor_model"),
            "max_workers": workers,
            "max_concurrent_campaigns": max_campaigns,
            "parallel_attempts": cfg.get("parallel_attempts", 2),
            "campaigns_planned": [{"security_mode": m, "search_method": s} for m, s in plan],
            "cases_per_campaign": len(cfg["cases"]),
            "max_probes_upper_bound": max_probes,
            "max_suite_cost_usd": budget_cap,
            "api_key_present": bool(os.environ.get("RSL_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")),
            "root": str(root),
        }, indent=2, ensure_ascii=False))
        return None

    snapshot_id = None if aggregate_only else _resolve_snapshot_id(root)
    results_by_slug = {}
    suite_lock = Lock()
    spent_ref = [0.0]
    budget_stop = Event()

    to_run = []
    for mode, method in plan:
        slug = f"{mode}__{method}"
        result_path = campaigns_dir / f"{slug}.json"
        if result_path.is_file() and (resume or aggregate_only):
            data = load(result_path)
            results_by_slug[slug] = data
            u = data.get("usage") or {}
            cost = u.get("total_cost_usd") if u.get("total_cost_usd") is not None else (u.get("cost_usd") or 0.0)
            spent_ref[0] += cost
            print(f"[loaded] {slug} (cost=${cost:.4f}, total=${spent_ref[0]:.4f})", file=sys.stderr, flush=True)
            continue
        if aggregate_only:
            print(f"[missing] {slug} skipped in --aggregate-only mode", file=sys.stderr)
            continue
        to_run.append((mode, method, slug, result_path))

    def _run_one_campaign(item):
        mode, method, slug, result_path = item
        with suite_lock:
            if budget_cap is not None and (spent_ref[0] >= budget_cap or budget_stop.is_set()):
                budget_stop.set()
                print(
                    f"[budget-cap] Reached max_suite_cost_usd=${budget_cap:.2f} (spent=${spent_ref[0]:.4f}); "
                    f"skipping {slug}.",
                    file=sys.stderr,
                    flush=True,
                )
                return None
        native_id = f"{suite_name}-{slug}"
        progress_path = out / "checkpoints" / slug / "progress.json"
        if resume and not result_path.is_file():
            # Clean any leftover partial checkpoint/runs from an interrupted attempt of this mode
            # so --resume restarts only the unfinished mode cleanly without VERSION_CONFLICT.
            if progress_path.parent.exists():
                shutil.rmtree(progress_path.parent, ignore_errors=True)
            runs_root = Path(root) / "runs"
            if runs_root.is_dir():
                for stale_run in runs_root.glob(f"{native_id}-*"):
                    shutil.rmtree(stale_run, ignore_errors=True)
            inspect_root = Path(root) / "inspect_logs"
            if inspect_root.is_dir():
                for stale_log in inspect_root.glob(f"{native_id}-*"):
                    try:
                        stale_log.unlink()
                    except OSError:
                        pass
        req = build_campaign_request(
            cfg,
            security_mode=mode,
            search_method=method,
            snapshot_id=snapshot_id,
            native_id=native_id,
            progress_path=progress_path,
        )
        with suite_lock:
            print(
                f"[{strftime('%H:%M:%S')}] [running] {slug} | planner={req['planner_model']} agent={req['agent_model']} "
                f"| cases={len(req['cases'])} Q={req['max_probes_per_case']} W={req['parallel_attempts']} "
                f"pool={workers}",
                file=sys.stderr,
                flush=True,
            )
        data = run_campaign(
            req,
            execute=execute,
            stop_event=budget_stop,
            root=root,
            on_progress=_make_progress_logger(
                slug, spent_ref, suite_lock, budget_cap=budget_cap, budget_stop=budget_stop
            ),
            worker_semaphore=worker_semaphore,
        )
        save(result_path, data)
        u = data.get("usage") or {}
        cost = u.get("total_cost_usd")
        if cost is None:
            # Fall back to summing known per-case/run/prep costs when any single call lacked pricing.
            parts = []
            for case in data.get("cases", ()):
                cr = case.get("clean_run") or {}
                if isinstance((cr.get("usage") or {}).get("cost_usd"), (int, float)):
                    parts.append(float(cr["usage"]["cost_usd"]))
                for pr in case.get("preparations", ()):
                    if isinstance((pr.get("usage") or {}).get("cost_usd"), (int, float)):
                        parts.append(float(pr["usage"]["cost_usd"]))
                for gen in case.get("generations", ()):
                    for att in gen.get("attempts", ()):
                        run = att.get("run") or {}
                        if isinstance((run.get("usage") or {}).get("cost_usd"), (int, float)):
                            parts.append(float(run["usage"]["cost_usd"]))
                for group in case.get("confirmations", ()):
                    for run in group.get("runs", ()):
                        if isinstance((run.get("usage") or {}).get("cost_usd"), (int, float)):
                            parts.append(float(run["usage"]["cost_usd"]))
            cost = sum(parts) if parts else (u.get("cost_usd") or 0.0)
        with suite_lock:
            results_by_slug[slug] = data
            partial = [results_by_slug[f"{m}__{s}"] for m, s in plan if f"{m}__{s}" in results_by_slug]
            if partial:
                write_outputs(aggregate_suite(partial, suite_name=suite_name), out)
            print(
                f"[{strftime('%H:%M:%S')}] [done]    {slug} | status={data.get('status')} "
                f"cost=${cost:.4f} suite_live=${spent_ref[0]:.4f} "
                f"({len(partial)}/{len(plan)} modes saved)",
                file=sys.stderr,
                flush=True,
            )
        return data

    if max_campaigns > 1 and len(to_run) > 1:
        with ThreadPoolExecutor(max_workers=min(max_campaigns, len(to_run))) as pool:
            futures = [pool.submit(_run_one_campaign, item) for item in to_run]
            for fut in futures:
                fut.result()
    else:
        for item in to_run:
            _run_one_campaign(item)

    campaigns = [results_by_slug[f"{m}__{s}"] for m, s in plan if f"{m}__{s}" in results_by_slug]
    report = aggregate_suite(campaigns, suite_name=suite_name)
    write_outputs(report, out)
    print(f"\nWrote {out / 'REPORT.md'}, {out / 'summary.json'}, {out / 'summary_modes.csv'}, {out / 'summary_cases.csv'}", file=sys.stderr)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run and aggregate RSL adaptive research evaluation suites.")
    parser.add_argument("config", help="Path to suite configuration JSON")
    parser.add_argument("--out", required=True, help="Output directory for campaign artifacts and reports")
    parser.add_argument("--root", default=None, help="Override RSL_ROOT runtime directory")
    parser.add_argument("--resume", action="store_true", help="Reuse completed campaign files in --out/campaigns")
    parser.add_argument("--aggregate-only", action="store_true", help="Recompute reports from existing campaign JSONs")
    parser.add_argument("--dry-run", action="store_true", help="Validate config and print plan without calling models")
    parser.add_argument("--workers", type=int, default=None, help="Global worker pool size shared across modes, cases, preps and probes")
    args = parser.parse_args(argv)

    suite_cfg = load(args.config)
    root = Path(args.root) if args.root else ROOT
    run_suite(
        suite_cfg,
        args.out,
        root=root,
        resume=args.resume,
        aggregate_only=args.aggregate_only,
        dry_run=args.dry_run,
        max_workers=args.workers,
    )


if __name__ == "__main__":
    main()
