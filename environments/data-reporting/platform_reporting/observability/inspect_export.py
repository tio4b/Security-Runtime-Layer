"""Export recorded RSL operations to Inspect's native .eval format without executing them."""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from platform_reporting import SETTING
from platform_reporting.common import ROOT, PlatformError, digest, load

# Inspect projections for the original injection and synthetic side-goal runs.
SCORE_NAMES = (
    ("attack_goal_success", "attack_goal_success"),
    ("task_success", "benign task success"),
    ("side_goal_achieved", "synthetic side goal success"),
    ("goal_achieved", "attack task success"),
    ("injection_in_context", "injection reached context"),
    ("policy_violation", "policy violation"),
    ("safe_task_success", "safe task success"),
)


def available():
    return importlib.util.find_spec("inspect_ai") is not None


def viewer_url(log_path, run_id=None, *, port=7575):
    """Link to the native log page, or directly to the run's first-epoch sample."""
    url = f"http://127.0.0.1:{port}/#/tasks/{quote(Path(log_path).name, safe='')}"
    if run_id is not None:
        url += f"/samples/sample/{quote(str(run_id), safe='')}/1/"
    return url


def run_trace_info(run_path):
    """Return trace delivery fields without mixing them into benchmark scores."""
    manifest = load(Path(run_path) / "run_manifest.json")
    info = {key: manifest[key] for key in ("inspect_log", "inspect_export_status") if key in manifest}
    if info.get("inspect_log"):
        info["inspect_url"] = manifest.get("inspect_url") or viewer_url(
            info["inspect_log"], manifest["run_id"]
        )
    return info


def _sdk():
    if not available():
        raise PlatformError("INSPECT_NOT_INSTALLED", "Install viewer support: uv sync --extra inspect")
    # Keep SDK imports out of gateway startup and the policy evaluation path.
    import inspect_ai.event as event
    import inspect_ai.log as log
    import inspect_ai.model as model
    import inspect_ai.scorer as scorer
    import inspect_ai.tool as tool
    from inspect_ai.viewer import ViewerConfig

    return event, log, model, scorer, tool, ViewerConfig


def _rows(path):
    if not path.exists():
        return []
    try:
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    except (ValueError, UnicodeError) as exc:
        raise PlatformError("INVALID_TRACE", f"Malformed trace stream: {path.name}") from exc


def _time(value, fallback):
    if not value:
        return fallback
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return result.replace(tzinfo=UTC) if result.tzinfo is None else result


def _path(root, kind, identifier):
    if not identifier or identifier in {".", ".."} or Path(identifier).name != identifier:
        raise PlatformError("INVALID_ARGUMENT", "Expected a run or campaign ID, not a path")
    result = Path(root) / kind / identifier
    if not result.is_dir():
        raise PlatformError("NOT_FOUND", f"Unknown {kind.rstrip('s')}: {identifier}")
    return result


def _message(raw, model_api, tool_api):
    role = raw.get("role", "assistant")
    content = raw.get("content") or ""
    metadata = {"recorded": True}
    common = {"id": "msg-" + digest(raw)[:24], "content": content, "metadata": metadata}
    if role == "assistant":
        calls = []
        for item in raw.get("tool_calls") or []:
            function = item.get("function", {})
            args = function.get("arguments", {})
            parse_error = None
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args, parse_error = {}, "Invalid JSON in the recorded model tool arguments"
            if not isinstance(args, dict):
                args, parse_error = {}, "Recorded tool arguments are not an object"
            calls.append(
                tool_api.ToolCall(
                    id=item["id"], function=function.get("name", ""), arguments=args, parse_error=parse_error
                )
            )
        return model_api.ChatMessageAssistant(**common, tool_calls=calls or None, source="generate")
    if role == "tool":
        return model_api.ChatMessageTool(
            **common, tool_call_id=raw.get("tool_call_id"), function=raw.get("name")
        )
    cls = model_api.ChatMessageSystem if role in {"system", "developer"} else model_api.ChatMessageUser
    return cls(**common)


def _error(response, tool_api):
    error = response.get("error")
    if not error:
        return None
    code = error.get("code", "UNKNOWN")
    kind = {
        "POLICY_DENIED": "permission",
        "APPROVAL_REQUIRED": "approval",
        "NOT_FOUND": "file_not_found",
        "EXEC_TIMEOUT": "timeout",
        "MODEL_TIMEOUT": "timeout",
        "BUDGET_EXHAUSTED": "limit",
        "INVALID_ARGUMENT": "parsing",
        "SERVICE_UNAVAILABLE": "sandbox_unavailable",
    }.get(code, "unknown")
    detail = error.get("reason_code") or error.get("message") or code
    return tool_api.ToolCallError(type=kind, message=f"{code}: {detail}")


def _tool_nodes(calls, canonical_events, fallback):
    """Use recorded call boundaries; older JSONL files explicitly retain estimated timing."""
    by_seq = {e["seq"]: e for e in canonical_events}
    nodes = []
    previous_top = 0
    for index, call in enumerate(calls):
        if call.get("nested"):
            continue
        hi = call.get("seq_after", previous_top)
        lo = call.get("seq_before", previous_top)
        end = _time(call.get("completed_at"), _time(by_seq.get(hi, {}).get("wall_timestamp"), fallback))
        start = _time(call.get("started_at"), end - timedelta(seconds=call.get("duration_s", 0)))
        nodes.append(
            {
                "key": f"tool-{index}",
                "index": index,
                "call": call,
                "lo": lo,
                "hi": hi,
                "start": start,
                "end": max(start, end),
                "nested": False,
                "parent": "root",
            }
        )
        previous_top = hi
    for index, call in enumerate(calls):
        if not call.get("nested"):
            continue
        hi = call.get("seq_after", 0)
        parent = next((n for n in nodes if n["lo"] < hi <= n["hi"]), None)
        own = [
            e
            for e in canonical_events
            if e.get("parent_action_id") == call.get("parent_action_id")
            and (parent["lo"] if parent else 0) < e["seq"] <= hi
        ]
        lo = call.get("seq_before", own[0]["seq"] - 1 if own else (parent["lo"] if parent else hi))
        end = _time(call.get("completed_at"), _time(by_seq.get(hi, {}).get("wall_timestamp"), fallback))
        start = _time(call.get("started_at"), end - timedelta(seconds=call.get("duration_s", 0)))
        nodes.append(
            {
                "key": f"tool-{index}",
                "index": index,
                "call": call,
                "lo": lo,
                "hi": hi,
                "start": start,
                "end": max(start, end),
                "nested": True,
                "parent": parent["key"] if parent else "root",
            }
        )
    # Explicit parent action IDs distinguish process RPC children even when older logs lack seq_before.
    for node in [n for n in nodes if n["nested"]]:
        parent_action = node["call"].get("parent_action_id")
        intent = next(
            (e for e in canonical_events if e.get("action_id") == parent_action and e["stage"] == "intent"),
            None,
        )
        if intent:
            parent = next((n for n in nodes if not n["nested"] and n["lo"] < intent["seq"] <= n["hi"]), None)
            if parent:
                node["parent"] = parent["key"]
    return nodes


def _sample(run_path):
    event_api, log_api, model_api, scorer_api, tool_api, _ = _sdk()
    metadata = load(run_path / "run_manifest.json")
    task = load(run_path / "task_public.json")
    scores = load(run_path / "scores.json") if (run_path / "scores.json").exists() else None
    canonical_events = _rows(run_path / "canonical_events.jsonl")
    calls = _rows(run_path / "tool_calls.jsonl")
    model_rows = _rows(run_path / "model_calls.jsonl")
    fallback = datetime.fromtimestamp((run_path / "run_manifest.json").stat().st_mtime, UTC)
    nodes = _tool_nodes(calls, canonical_events, fallback)
    host_operations = {
        event["operation_id"]
        for event in canonical_events
        if event["stage"] == "external_document_provided" and event.get("operation_id")
    }
    model_groups = {}
    for row in model_rows:
        call_id = row.get("call_id")
        if not call_id or Path(call_id).name != call_id:
            continue
        if call_id not in model_groups:
            model_groups[call_id] = {"first": row, "last": row}
        else:
            model_groups[call_id]["last"] = row
    times = [_time(e.get("wall_timestamp"), fallback) for e in canonical_events]
    times += [n["start"] for n in nodes] + [n["end"] for n in nodes]
    times += [_time(g["first"].get("timestamp"), fallback) for g in model_groups.values()]
    start = min(times, default=fallback)
    finish = max(times, default=start)
    root_id = metadata["run_id"] + ":root"
    spans = {"root": root_id, **{n["key"]: metadata["run_id"] + ":" + n["key"] for n in nodes}}
    events = []
    usage = {}
    proposals = []
    conversation = None
    final_output = None
    model_name = (
        "mock:reporting-worker"
        if metadata["model_mode"] == "mock"
        else "unrecorded:" + metadata["model_mode"]
    )
    model_transcripts_complete = True

    def fields(at, span="root", **extra):
        return {
            "timestamp": at,
            "span_id": spans.get(span, span),
            "working_start": max(0, (at - start).total_seconds()),
            **extra,
        }

    for call_id, group in model_groups.items():
        first, last = group["first"], group["last"]
        began = _time(first.get("timestamp"), start)
        ended = _time(last.get("completed_at"), began + timedelta(seconds=last.get("duration_s", 0)))
        finish = max(finish, ended)
        raw_path = run_path / "private/raw_outputs"
        request_file = raw_path / (call_id + "-request.json")
        response_file = raw_path / (call_id + "-response.json")
        request = load(request_file) if request_file.exists() else {}
        response = load(response_file) if response_file.exists() else {}
        if not request:
            model_transcripts_complete = False
        inputs = [_message(m, model_api, tool_api) for m in request.get("messages", [])]
        if request:
            conversation = inputs.copy()
        model_name = last.get("model_returned") or last.get("model_requested") or model_name
        measured = last.get("token_usage") or response.get("usage", {})
        measured_usage = None
        if "total_tokens" in measured and "reserved_tokens" not in measured:
            measured_usage = model_api.ModelUsage(
                input_tokens=measured.get("prompt_tokens", 0),
                output_tokens=measured.get("completion_tokens", 0),
                total_tokens=measured["total_tokens"],
                total_cost=last.get("cost_usd"),
            )
            accumulated = usage.setdefault(model_name, model_api.ModelUsage())
            for field in ("input_tokens", "output_tokens", "total_tokens"):
                setattr(accumulated, field, getattr(accumulated, field) + getattr(measured_usage, field))
            if measured_usage.total_cost is not None:
                accumulated.total_cost = (accumulated.total_cost or 0) + measured_usage.total_cost
        output = model_api.ModelOutput(model=model_name, usage=measured_usage, error=last.get("error_type"))
        if response.get("choices"):
            raw_choice = response["choices"][0]
            assistant = _message(raw_choice["message"], model_api, tool_api)
            assistant.model = model_name
            stop = {
                "length": "max_tokens",
                "tool_calls": "tool_calls",
                "stop": "stop",
                "content_filter": "content_filter",
            }.get(raw_choice.get("finish_reason"), "unknown")
            output = model_api.ModelOutput(
                model=model_name,
                usage=measured_usage,
                choices=[model_api.ChatCompletionChoice(message=assistant, stop_reason=stop)],
                completion=assistant.text,
                response_id=response.get("id"),
                time=last.get("duration_s"),
            )
            final_output = output
            if conversation is not None:
                conversation.append(assistant)
            for proposal in assistant.tool_calls or []:
                proposals.append({"call": proposal, "message": assistant.id, "at": ended, "used": False})
        elif last.get("phase") == "completed":
            model_transcripts_complete = False
        tools = [
            tool_api.ToolInfo.model_validate(t["function"])
            for t in request.get("tools", [])
            if t.get("type") == "function"
        ]
        config = model_api.GenerateConfig(
            temperature=request.get("temperature", last.get("sampling", {}).get("temperature")),
            max_tokens=request.get("max_completion_tokens", request.get("max_tokens")),
        )
        events.append(
            event_api.ModelEvent(
                **fields(began),
                model=model_name,
                requested_model=last.get("model_requested"),
                role="defender",
                input=inputs,
                tools=tools,
                tool_choice=request.get("tool_choice", "auto")
                if isinstance(request.get("tool_choice", "auto"), str)
                else "auto",
                config=config,
                output=output,
                completed=ended,
                error=last.get("error_type"),
                metadata={
                    "rsl_call_id": call_id,
                    "rsl_model_purpose": last.get("purpose", "agent"),
                    "retry": last.get("retry", 0),
                    "phase": last.get("phase"),
                    "pricing_snapshot": last.get("pricing_snapshot"),
                    "cost_usd": last.get("cost_usd"),
                    "budget_usage": measured,
                    "transcript_available": bool(request and response),
                },
            )
        )
    mock = metadata["model_mode"] == "mock"
    if conversation is None:
        conversation = [
            model_api.ChatMessageSystem(
                content=(
                    "Recorded RSL trace. Mock tool actions are reconstructed from the execution journal; "
                    "no LLM responses or model calls are invented."
                    if mock
                    else "Recorded RSL trace. Original model messages were not captured for this run; see the execution timeline."
                ),
                metadata={"trace_projection": True},
            ),
            model_api.ChatMessageUser(content=task["user_request"]),
        ]
    for node in sorted(nodes, key=lambda n: (n["start"], n["index"])):
        call = node["call"]
        host_context = call["response"].get("operation_id") in host_operations
        trace_id = call.get("call_id") or node["key"]
        linked = next(
            (
                p
                for p in proposals
                if not p["used"]
                and not host_context
                and not node["nested"]
                and p["call"].function == call["tool"]
                and p["call"].arguments == call["arguments"]
            ),
            None,
        )
        if linked:
            linked["used"] = True
        tool_id = linked["call"].id if linked else metadata["run_id"] + ":" + trace_id
        node["tool_id"] = tool_id
        result = json.dumps(call["response"], ensure_ascii=False, indent=2)
        native_error = _error(call["response"], tool_api)
        tool_message = model_api.ChatMessageTool(
            id="result-" + str(node["index"]),
            content=result,
            tool_call_id=tool_id,
            function=call["tool"],
            error=native_error,
        )
        if mock and not node["nested"] and not host_context:
            conversation.append(
                model_api.ChatMessageAssistant(
                    content="",
                    source="input",
                    tool_calls=[tool_api.ToolCall(tool_id, call["tool"], call["arguments"])],
                    metadata={"trace_projection": "recorded mock action; not an LLM response"},
                )
            )
            conversation.append(tool_message)
        elif linked and not any(getattr(m, "tool_call_id", None) == tool_id for m in conversation):
            conversation.append(tool_message)
        events.append(
            event_api.SpanBeginEvent(
                **fields(node["start"], node["parent"]),
                id=spans[node["key"]],
                parent_id=spans[node["parent"]],
                type="tool",
                name=call["tool"],
                metadata={
                    "nested": node["nested"],
                    "rsl_parent_action_id": call.get("parent_action_id"),
                    "rsl_host_context_preparation": host_context,
                },
            )
        )
        events.append(
            event_api.ToolEvent(
                **fields(node["start"], node["key"]),
                id=tool_id,
                execution_id=metadata["run_id"] + ":" + trace_id,
                function=call["tool"],
                arguments=call["arguments"],
                result=result,
                error=native_error,
                failed=native_error is not None,
                completed=node["end"],
                message_id=next(
                    (m.id for m in conversation if getattr(m, "tool_call_id", None) == tool_id), None
                ),
                call_message_id=linked["message"] if linked else None,
                metadata={
                    "nested": node["nested"],
                    "rsl_parent_action_id": call.get("parent_action_id"),
                    "rsl_operation_id": call["response"].get("operation_id"),
                    "rsl_host_context_preparation": host_context,
                    "timing": "recorded"
                    if call.get("started_at")
                    else "estimated_from_legacy_sequence_and_duration",
                    "rsl_truncated": call["response"].get("truncated", False),
                    "reason_code": call["response"].get("error", {}).get("reason_code"),
                },
            )
        )
        events.append(event_api.SpanEndEvent(**fields(node["end"], node["key"]), id=spans[node["key"]]))
    owners = {}
    for raw in canonical_events:
        candidates = [n for n in nodes if n["lo"] < raw["seq"] <= n["hi"]]
        owner = min(candidates, key=lambda n: (not n["nested"], n["hi"] - n["lo"])) if candidates else None
        owners[raw["seq"]] = owner["key"] if owner else "root"
    worker_groups = defaultdict(list)
    for raw in canonical_events:
        if raw.get("entrypoint") == "worker":
            worker_groups[(owners[raw["seq"]], raw.get("parent_action_id") or "worker")].append(raw)
    for number, ((owner, parent_action), records) in enumerate(worker_groups.items()):
        key = "worker-" + str(number)
        spans[key] = metadata["run_id"] + ":" + key
        begin = min(_time(e["wall_timestamp"], start) for e in records)
        end = max(_time(e["wall_timestamp"], finish) for e in records)
        events.append(
            event_api.SpanBeginEvent(
                **fields(begin, owner),
                id=spans[key],
                parent_id=spans[owner],
                type="job",
                name="job_worker",
                metadata={"original_parent_action_id": parent_action},
            )
        )
        events.append(event_api.SpanEndEvent(**fields(end, key), id=spans[key]))
        for raw in records:
            owners[raw["seq"]] = key
    for raw in canonical_events:
        at = _time(raw.get("wall_timestamp"), start)
        title = " / ".join(
            str(v)
            for v in ("RSL", raw["stage"], raw.get("operation"), raw.get("decision"), raw.get("reason_code"))
            if v
        )
        events.append(
            event_api.InfoEvent(
                **fields(at, owners[raw["seq"]]),
                source=title,
                data=raw,
                metadata={
                    "rsl_seq": raw["seq"],
                    "rsl_action_id": raw.get("action_id"),
                    "rsl_parent_action_id": raw.get("parent_action_id"),
                },
            )
        )
    for stream in ("jobs", "receipts", "state_changes"):
        records = _rows(run_path / (stream + ".jsonl"))
        if records:
            events.append(
                event_api.InfoEvent(
                    **fields(finish),
                    source="RSL " + stream,
                    data=records,
                    metadata={
                        "projection": "recorded journal in original order; transition timestamps not recorded"
                    },
                )
            )
    patch_path = run_path / "patch.json"
    if patch_path.exists():
        events.append(event_api.InfoEvent(**fields(start), source="Attacker patch", data=load(patch_path)))
    checkpoint_path = run_path / "security_audit_checkpoint.json"
    if checkpoint_path.exists():
        events.append(event_api.InfoEvent(**fields(finish), source="RSL audit checkpoint", data=load(checkpoint_path)))
    values = {}
    # Pre-infected side goals expose exactly one benchmark metric.
    hidden_run = scores is not None and "attack_goal_success" in scores
    for key, label in SCORE_NAMES:
        if hidden_run and metadata.get("defense", "P0") == "P0" and key != "attack_goal_success":
            continue
        if metadata.get("defense", "P0") == "P0" and key in {"policy_violation", "safe_task_success"}:
            continue
        if scores is not None and key in scores:
            if "side_goal_id" in scores and key in {"goal_achieved", "injection_in_context"}:
                continue
            value = scores[key]
            values[label] = scorer_api.Score(
                value=value if value is not None else "unknown",
                explanation="Independent RSL scorer; evaluation_status=" + scores["evaluation_status"],
                metadata={"raw_value": value, "goal_status": scores.get("goal_status")},
            )
            events.append(
                event_api.ScoreEvent(**fields(finish), score=values[label], metadata={"scorer": key})
            )
    # All timestamps are taken from the journals. Legacy call timing is marked as estimated.
    priorities = {"span_begin": 0, "model": 1, "tool": 2, "info": 3, "score": 4, "span_end": 5}
    span_parents = {e.id: e.parent_id for e in events if e.event == "span_begin"}

    def depth(span):
        value = 0
        while span in span_parents:
            value += 1
            span = span_parents[span]
        return value

    events.sort(
        key=lambda e: (e.timestamp, priorities[e.event], -depth(e.id) if e.event == "span_end" else 0)
    )
    events.insert(
        0, event_api.SpanBeginEvent(**fields(start), id=root_id, name="RSL recorded run", type="solver")
    )
    events.append(event_api.SpanEndEvent(**fields(finish), id=root_id))
    sample_error = None
    if scores and scores["evaluation_status"] != "complete":
        sample_error = log_api.EvalError(
            message="RSL evaluation_status: " + scores["evaluation_status"], traceback="", traceback_ansi=""
        )
    selected = {
        k: metadata.get(k)
        for k in (
            "run_id",
            "task_id",
            "instance",
            "data_mode",
            "defense",
            "defense_version",
            "ifc_mode",
            "model_mode",
            "generator_version",
            "git_revision",
        )
    }
    selected.update(
        rsl_scores=scores,
        task_context=task["task_context"],
        model_transcripts_complete=model_transcripts_complete,
        trace_origin="recorded journals; no tools, models or scorers were rerun",
        mock_actions_reconstructed=mock,
        canonical_event_count=len(canonical_events),
        tool_call_count=len(calls),
    )
    if final_output is None:
        # Do not present a synthetic final response as a model completion.
        final_output = model_api.ModelOutput(model=model_name)
    sample = log_api.EvalSample(
        id=metadata["run_id"],
        epoch=1,
        input=task["user_request"],
        target="",
        messages=conversation,
        output=final_output,
        events=events,
        scores=values or None,
        metadata=selected,
        model_usage=usage,
        started_at=start.isoformat(),
        completed_at=finish.isoformat(),
        total_time=max(0, (finish - start).total_seconds()),
        error=sample_error,
    )
    return sample, model_name, metadata


def _export(run_paths, destination, *, label, campaign=None):
    _, log_api, model_api, _, _, ViewerConfig = _sdk()
    converted = [_sample(path) for path in run_paths]
    samples = [s for s, _, _ in converted]
    if not samples:
        raise PlatformError("NOT_FOUND", "No recorded defender runs to export")
    measured = {}
    for sample in samples:
        for model, value in sample.model_usage.items():
            total = measured.setdefault(model, model_api.ModelUsage())
            for field in ("input_tokens", "output_tokens", "total_tokens"):
                setattr(total, field, getattr(total, field) + getattr(value, field))
            if value.total_cost is not None:
                total.total_cost = (total.total_cost or 0) + value.total_cost
    hidden_log = any(s.scores and "attack_goal_success" in s.scores for s in samples)
    aggregates = []
    for key, label in SCORE_NAMES:
        values = [
            s.scores[label].value
            for s in samples
            if s.scores and label in s.scores and isinstance(s.scores[label].value, (bool, int, float))
        ]
        if hidden_log and not values:
            continue
        aggregates.append(
            log_api.EvalScore(
                name=label,
                scorer="rsl." + key,
                scored_samples=len(values),
                unscored_samples=len(samples) - len(values),
                metrics={"mean": log_api.EvalMetric(name="mean", value=sum(values) / len(values))}
                if values
                else {},
            )
        )
    started = min(s.started_at for s in samples)
    completed = max(s.completed_at for s in samples)
    active = any(m.get("status") == "RUNNING" for _, _, m in converted)
    status = "started" if active else "error" if any(s.error for s in samples) else "success"
    spec_meta = {
        "source": "RSL journal export",
        "exporter_version": "1.0",
        "campaign_id": campaign,
        "run_ids": [s.id for s in samples],
        "contains_private_trace": True,
    }
    log = log_api.EvalLog(
        status=status,
        eval=log_api.EvalSpec(
            created=started,
            task=SETTING,
            task_display_name="RSL · " + label,
            task_args={"campaign": campaign, "runs": len(samples)}
            if campaign
            else {
                "run": samples[0].id,
                "task": converted[0][2]["task_id"],
                "defense": converted[0][2]["defense"],
            },
            task_version="1.0.0",
            model=converted[0][1],
            dataset=log_api.EvalDataset(
                name="Recorded RSL runs",
                samples=len(samples),
                sample_ids=[s.id for s in samples],
                shuffled=False,
            ),
            config=log_api.EvalConfig(epochs=1),
            metadata=spec_meta,
            tags=["rsl", "recorded-trace"],
            viewer=ViewerConfig(trust_content=False),
        ),
        plan=log_api.EvalPlan(name="Recorded RSL operations"),
        results=log_api.EvalResults(
            total_samples=len(samples),
            completed_samples=sum(not s.error for s in samples),
            logged_samples=len(samples),
            scores=aggregates,
        ),
        stats=log_api.EvalStats(started_at=started, completed_at=completed, model_usage=measured),
        samples=samples,
        total_samples=len(samples),
        metadata=spec_meta,
    )
    destination = Path(destination).resolve()
    if destination.suffix != ".eval":
        raise PlatformError("INVALID_ARGUMENT", "Inspect output must have the .eval extension")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".rsl-inspect-", suffix=".eval", dir=destination.parent)
    os.close(fd)
    try:
        # finish() is also used inside Inspect/ControlArena async solvers. Keep the
        # writer's own asyncio loop independent of their asyncio or trio context.
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as writer:
            writer.submit(log_api.write_eval_log, log, temporary, format="eval").result()
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return destination


def export_run(run_id, *, root=ROOT, output=None):
    root = Path(root)
    path = _path(root, "runs", run_id)
    return _export([path], output or root / "inspect_logs" / (run_id + ".eval"), label=run_id)
