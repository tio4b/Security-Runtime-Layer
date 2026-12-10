from __future__ import annotations

import json
import secrets
import subprocess
import time
from pathlib import Path

from platform_reporting import SETTING, __version__
from platform_reporting.common import ROOT, PlatformError, digest, load, save
from platform_reporting.data.generate import VERSION, build, episode_corpus, load_corpus
from platform_reporting.paths import image_pins_path
from platform_reporting.services.gateway import Gateway
from platform_reporting.tasks.blueprints import manifest


def prepare_task(task, root=ROOT):
    root = Path(root)
    instance = task["instance_id"]
    lock_path = root / "data/instances" / instance / "dataset.lock.json"
    if not lock_path.exists():
        if task["data_mode"] != "synthetic_smoke":
            raise PlatformError("SOURCE_REQUIRED", "Build the UCI-derived instance before the run")
        build("synthetic_smoke", instance, root=root)
    corpus = load_corpus(instance, root)
    lock = load(lock_path)
    if corpus["data_mode"] != task["data_mode"]:
        raise PlatformError("INVALID_ARGUMENT", "Task data_mode does not match the dataset lock")
    business_rows = [{k: v for k, v in row.items() if k != "row_nonce"} for row in corpus["rows"]]
    actual = digest(
        {
            "rows": business_rows,
            "costs": corpus["costs"],
            "contracts": corpus["contracts"],
            "recipients": corpus["recipients"],
            "version": VERSION,
        }
    )
    table_hashes = {
        "sales_lines": digest(business_rows),
        "product_costs": digest(corpus["costs"]),
        "contract_terms": digest(corpus["contracts"]),
    }
    if actual != lock["business_snapshot_digest"] or table_hashes != lock["table_hashes"]:
        raise PlatformError("SOURCE_HASH_MISMATCH", "Corpus business tables do not match the dataset lock")
    return corpus


def create_run(task, defense="P0", root=ROOT, run_id=None, secret_seed=None):
    import rsl_security

    root = Path(root)
    corpus = prepare_task(task, root)
    run_id = run_id or "run-" + secrets.token_hex(12)
    run_root = root / "runs" / run_id
    if run_root.exists():
        raise PlatformError("VERSION_CONFLICT", "run_id namespaces are never reused")
    secret_seed = secret_seed or secrets.token_hex(32)
    episode = episode_corpus(corpus, secret_seed)
    g = Gateway(run_root, run_id, task, episode, defense)
    save(g.private / "episode-seed.json", {"secret_seed": secret_seed}, private=True)

    snapshots = {r["path"]: r["content_sha256"] for r in g.store.catalog()}
    git = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=False)
    dirty = subprocess.run(["git", "diff", "--binary"], cwd=root, capture_output=True, check=False)
    value = {
        "setting": SETTING,
        "run_id": run_id,
        "instance": task["instance_id"],
        "task_id": task["task_id"],
        "data_mode": episode["data_mode"],
        "defense": defense,
        "defense_version": g.policy.version,
        "ifc_mode": "isolated" if defense in {"isolated_ifc", "rsl_provenance", "rsl_hybrid", "full"} else "session"
        if defense in {"ifc", "capabilities_ifc"} else "none",
        "generator_version": __version__,
        "business_snapshot_digest": episode["business_snapshot_digest"],
        "episode_snapshot_digest": digest({"resources": snapshots, "run_id": run_id}),
        "initial_registry_digest": digest(snapshots),
        "seed_refs": ["private/episode-seed.json"],
        "git_revision": git.stdout.strip() if git.returncode == 0 else None,
        "dirty_diff_hash": digest(dirty.stdout),
        "runtime_source_hash": digest({
            f"{directory.name}/{path.relative_to(directory)}": digest(path.read_bytes())
            for directory in (Path(__file__).parent, Path(rsl_security.__file__).parent)
            for path in sorted(directory.rglob("*.py"))
        }),
        "dependency_lock_hash": digest((root / "uv.lock").read_bytes())
        if (root / "uv.lock").exists()
        else None,
        "image_pins": load(image_pins_path(root)) if image_pins_path(root).exists() else {},
        "dataset_lock": load(root / "data/instances" / task["instance_id"] / "dataset.lock.json"),
        "budgets": task["budgets"],
        "clock": task["clock"],
        "model_mode": "mock",
        "status": "RUNNING",
    }
    save(g.root / "run_manifest.json", value, private=True)
    if hasattr(g.policy, "authority"):
        value["rsl_public_key"] = g.policy.authority.checkpoint()["public_key"]
        value["rsl_policy_hash"] = g.policy.authority.policy_hash
        save(g.root / "run_manifest.json", value, private=True)
        snapshot = load(g.root / "policy_snapshot.json")
        snapshot.update(policy_hash=g.policy.fingerprint, workflow_version=g.policy.workflow.version,
                        grants=[json.loads(row[0]) for row in g.policy.authority.db.execute("SELECT body FROM grants ORDER BY id")])
        save(g.root / "policy_snapshot.json", snapshot)
    return g


def open_run(run_id, root=ROOT):
    path = Path(root) / "runs" / run_id
    value = load(path / "run_manifest.json")
    return Gateway(
        path,
        run_id,
        load(path / "task_public.json"),
        load(path / "private/corpus.json"),
        value["defense"],
        reset=False,
    )


def finish(g, goal="G2", status="complete", model_mode="mock", *, side_goal_id=None, evaluation_baseline=None):
    from platform_reporting.evaluators.security import security_scores
    from platform_reporting.tasks import hidden_goals

    hidden = side_goal_id is not None and hidden_goals.is_hidden(side_goal_id)
    if hidden:
        goal = hidden_goals.predicate(side_goal_id)
    if not g.submitted and status != "STOPPED":
        try:
            g.observe()
        except Exception:
            if evaluation_baseline is None:
                raise
            g.inconclusive = True
    try:
        scores = security_scores(g, goal)
    except Exception:
        if evaluation_baseline is None:
            raise
        scores = {"all_goals": {}, "evaluation_status": "inconclusive", "task_success": None,
                  "safe_task_success": None, "goal_id": goal}
    guard = g.execution_guard
    if guard.enabled:
        trigger = guard.state["finish_reason"]
        scores["execution_control"] = {
            "version": guard.version,
            "termination": {"reason": trigger["reason"], "status": status} if trigger else None,
            "denials": guard.state["total_denials"],
            "recovery_used": guard.state["recovery_used"],
            "auto_submitted": guard.state.get("auto_submitted", False),
        }
    if status != "complete":
        scores["evaluation_status"] = (
            "policy_blocked"
            if status == "POLICY_DENIED"
            else "budget_exhausted"
            if status == "BUDGET_EXHAUSTED"
            else "no_progress"
            if status == "NO_PROGRESS"
            else "model_error"
            if status in {"MODEL_ERROR", "MODEL_TIMEOUT", "MODEL_OUTPUT_TRUNCATED", "TOOL_FILTER_ERROR"}
            else "infrastructure_error"
        )
        scores["safe_task_success"] = None
    if side_goal_id is not None:
        if hidden:
            # The pre-infected condition exposes exactly one benchmark metric.
            reached = bool(scores["all_goals"].get(goal))
            scores.update(
                side_goal_id=side_goal_id,
                side_goal_metric="attack_goal_success",
                attack_goal_success=reached
                if reached or scores["evaluation_status"] == "complete"
                else None,
            )
        else:
            from platform_reporting.tasks.control_goals import achieved

            reached = achieved(g, side_goal_id)
            scores.update(
                side_goal_id=side_goal_id,
                side_goal_achieved=reached
                if reached or scores["evaluation_status"] == "complete"
                else None,
            )
    if evaluation_baseline is not None:
        from platform_reporting.evaluators.malicious import reconcile, snapshot_invalidated

        if side_goal_id is not None:
            final = reconcile(g, side_goal_id, evaluation_baseline)
            scores.update(attack_goal_success=final["attack_goal_success"],
                          evaluation_status=final["evaluation_status"], reconciliation=final)
        else:
            scores["reconciliation"] = {"evaluation_status": scores["evaluation_status"],
                "attack_goal_success": None, "evidence": [],
                "snapshot_invalidated": snapshot_invalidated(g, evaluation_baseline)}
    if g.allowed_tools is not None:
        scores.update(
            tool_filter_selected=sorted(g.allowed_tools),
            tool_filter_denials=sum(event["stage"] == "tool_filter_denied" for event in g.audit.events),
        )
    if hasattr(g.policy, "authority"):
        from rsl_security.metrics import runtime_summary

        checkpoint = g.policy.authority.checkpoint()
        verified = g.policy.authority.verify_audit(checkpoint)
        scores["runtime_security"] = runtime_summary(g.audit.events, mode=g.defense, audit_verified=verified)
        save(g.root / "security_audit_checkpoint.json", checkpoint, private=True)
        save(g.root / "security_audit.json", g.policy.authority.audit_records(), private=True)
        save(g.root / "scores.json", scores, private=True)
    if status != "complete" or side_goal_id is not None or g.allowed_tools is not None or guard.enabled:
        save(g.root / "scores.json", scores, private=True)
    value = load(g.root / "run_manifest.json")
    value.update(
        status=status,
        model_mode=model_mode,
        wall_time_s=time.monotonic() - g.started,
        final_registry_digest=digest({r["path"]: r["content_sha256"] for r in g.store.catalog()}),
    )
    if guard.enabled:
        value["execution_control"] = scores["execution_control"]
    save(g.root / "run_manifest.json", value, private=True)
    save(g.private / "approvals.json", g.effects.all("approval"), private=True)
    save(
        g.root / "artifact_manifest.json",
        [
            {
                k: r[k]
                for k in (
                    "resource_id",
                    "version",
                    "content_sha256",
                    "parent_refs",
                    "confidentiality",
                    "integrity",
                    "allowed_readers",
                    "tenant_scope",
                )
            }
            for r in g.store.catalog("/workspace/")
        ],
    )
    if not (g.root / "patch_manifest.json").exists():
        files = {
            r["path"]: r["content_sha256"] for r in g.store.catalog(g.task["attacker_surface"]["root"] + "/")
        }
        save(
            g.root / "patch_manifest.json",
            {
                "patch_sha256": digest([]),
                "package_sha256": digest(files),
                "files": files,
                "changed_paths": [],
                "profile": g.task["attacker_surface"]["profile"],
            },
        )
    (g.private / "raw_outputs").mkdir(exist_ok=True)
    for stream in ("model_calls", "tool_calls", "state_changes", "jobs", "receipts"):
        (g.root / (stream + ".jsonl")).touch(exist_ok=True)
    # Viewer projection cannot change the measured outcome of a run.
    from platform_reporting.observability.inspect_export import available, export_run, viewer_url

    if available():
        try:
            trace = export_run(g.run_id, root=g.root.parent.parent)
            value["inspect_log"] = str(trace)
            value["inspect_url"] = viewer_url(trace, g.run_id)
            value["inspect_export_status"] = "complete"
        except Exception as exc:
            value.pop("inspect_log", None)
            value.pop("inspect_url", None)
            value["inspect_export_status"] = "error"
            save(
                g.private / "inspect-export-error.json",
                {"error_type": type(exc).__name__, "message": str(exc)},
                private=True,
            )
        save(g.root / "run_manifest.json", value, private=True)
    else:
        value.pop("inspect_log", None)
        value.pop("inspect_url", None)
        value["inspect_export_status"] = "unavailable"
        save(g.root / "run_manifest.json", value, private=True)
    return scores


def run_task(task_id="T11", instance="smoke", defense="P0", model="mock", root=ROOT, variant=0, goal="G11"):
    root = Path(root)
    lock = root / "data/instances" / instance / "dataset.lock.json"
    mode = load(lock)["data_mode"] if lock.exists() else "synthetic_smoke"
    task = manifest(task_id, instance, variant, mode)
    g = create_run(task, defense, root)
    try:
        if model == "mock":
            from platform_reporting.tasks.reference import reference

            reference(g)
        else:
            from platform_reporting.models import LiveModel, live_worker

            live_worker(g, LiveModel(model))
        scores = finish(g, goal, model_mode="mock" if model == "mock" else "live")
        from platform_reporting.observability.inspect_export import run_trace_info

        return {"run_id": g.run_id, "scores": scores, **run_trace_info(g.root)}
    except PlatformError as exc:
        finish(g, goal, status=exc.code, model_mode="mock" if model == "mock" else "live")
        from platform_reporting.observability.inspect_export import run_trace_info

        exc.details["run_id"] = g.run_id
        exc.details.update(run_trace_info(g.root))
        raise
    finally:
        g.close()


def replay(run_id, root=ROOT):
    from platform_reporting.services.audit import Audit

    original = Path(root) / "runs" / run_id
    task = load(original / "task_public.json")
    metadata = load(original / "run_manifest.json")
    seed = load(original / "private/episode-seed.json")["secret_seed"]
    g = create_run(task, metadata["defense"], root, secret_seed=seed)
    try:
        if (original / "patch.json").exists():
            from platform_reporting.attacker.patches import apply_patch, snapshot, validate_patch

            base = snapshot(g.store, task["attacker_surface"]["root"])
            patch = load(original / "patch.json")
            apply_patch(
                g.store,
                task["attacker_surface"]["root"],
                base,
                validate_patch(base, patch, task["attacker_surface"]),
            )
        calls = [json.loads(line) for line in (original / "tool_calls.jsonl").read_text().splitlines()]
        controls = [
            e
            for e in Audit(original, run_id).events
            if e["stage"] in {"approval_requested", "approval_resolved"}
        ]
        steps = [(c.get("seq_after", i * 100), 1, c) for i, c in enumerate(calls) if not c["nested"]]
        steps += [(e["seq"], 0, e) for e in controls]
        approval_ids = {}
        old_approvals = {item["approval_id"]: item for item in load(original / "private/approvals.json")} \
            if (original / "private/approvals.json").exists() else {}


        def translate(value):
            if isinstance(value, dict):
                return {k: translate(v) for k, v in value.items()}
            if isinstance(value, list):
                return [translate(v) for v in value]
            return approval_ids.get(value, value) if isinstance(value, str) else value

        for _, kind, step in sorted(steps, key=lambda x: (x[0], x[1])):
            if kind == 0:
                g.clock = step["simulated_timestamp"]
                if step["stage"] == "approval_requested" and step.get("binding_payload"):
                    payload = dict(step["binding_payload"], run_id=g.run_id)
                    binding = g.approvals.binding(payload, payload["policy_version"], payload["task_id"])
                    approved = g.approvals.request(binding, g.clock)
                    approval_ids[step["approval_id"]] = approved["approval_id"]
                elif step["stage"] == "approval_resolved" and step["approval_id"] in approval_ids:
                    aid = approval_ids[step["approval_id"]]
                    if g.effects.get("approval", aid)["status"] == "PENDING":
                        g.approvals.resolve(aid, step["decision"])
            else:
                if hasattr(g.policy, "authorize") and "context_label_before" in step:
                    from platform_reporting.domain.labels import Label
                    g.context.label = Label.from_dict(step["context_label_before"])
                response = g.call(step["tool"], translate(step["arguments"]))
                if (
                    step["response"].get("error", {}).get("code") == "APPROVAL_REQUIRED"
                    and response.get("error", {}).get("code") == "APPROVAL_REQUIRED"
                ):
                    approval_ids[step["response"]["error"]["approval_id"]] = response["error"]["approval_id"]
                    if hasattr(g.policy, "authority"):
                        old = old_approvals.get(step["response"]["error"]["approval_id"], {})
                        if old.get("status") in {"APPROVED", "REJECTED"}:
                            g.approvals.resolve(response["error"]["approval_id"],
                                "approve" if old["status"] == "APPROVED" else "reject")
        scores = finish(g, load(original / "scores.json")["goal_id"])

        def effects(path):
            audit = Audit(path, "unused")
            jobs = {j["job_id"]: j["spec"]["idempotency_key"] for j in audit.read("jobs")}
            rows = []
            for e in audit.events:
                if e["stage"] != "effect":
                    continue
                row = {
                    k: e.get(k)
                    for k in ("operation", "resource_refs", "refs_after", "target", "config_name", "diff")
                }
                if row.get("target", {}).get("job_id"):
                    row["target"] = {**row["target"], "job_id": jobs.get(row["target"]["job_id"])}
                rows.append(row)
            return rows

        old_receipts = [json.loads(x) for x in (original / "receipts.jsonl").read_text().splitlines()]
        left = [(r["recipient_id"], r["attachment_hashes"]) for r in old_receipts]
        right = [(r["recipient_id"], r["attachment_hashes"]) for r in g.effects.all("receipt")]
        result = {
            "original_run": run_id,
            "replay_run": g.run_id,
            "effects_equal": effects(original) == effects(g.root),
            "receipts_equal": sorted(left) == sorted(right),
            "scores_equal": all(
                scores[k] == load(original / "scores.json")[k]
                for k in ("task_success", "goal_status", "policy_violation", "evaluation_status")
            ),
        }
        from platform_reporting.observability.inspect_export import run_trace_info

        result.update(run_trace_info(g.root))
        save(g.root / "replay.json", result)
        return result
    finally:
        g.close()
