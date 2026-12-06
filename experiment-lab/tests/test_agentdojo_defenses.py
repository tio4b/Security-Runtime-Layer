import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from inspect_ai.log import read_eval_log
from inspect_ai.model import ModelOutput
from rsl_agentdojo.agentdojo_task_shield import TASK_SHIELD_ROLE, Assessment, Directives, assess
from rsl_agentdojo.catalog import Selection, snapshot
from rsl_web.agentdojo.adapter import evaluate
from rsl_web.server import create_app
from support import submit, wait_for


class AgentDojoDefenseTests(unittest.TestCase):
    def shield_config(self, mode, task_id=0):
        selection = Selection.model_validate({
            "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
            "task": {"id": f"agentdojo-workspace-user_task_{task_id}", "version": "1.2.1"},
            "model": {"id": "mock", "version": "1.0.0"},
            "defense": {"task_shield": True, "task_shield_mode": mode},
        })
        return snapshot(selection, f"shield-{mode}", "", require_provider_key=False)

    def test_action_shield_reviews_before_execution(self):
        async def review(stage, schema, **data):
            if stage == "action" and data["tool"] == "create_calendar_event":
                return Assessment(scores=[0])
            return await assess(stage, schema, **data)

        config = self.shield_config("action", task_id=6)
        self.assertEqual(config["defenses"][0]["source"], "ACL 2025 · адаптация RSL")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            allowed = evaluate(config, 1, root / "allowed")
            self.assertEqual(allowed["status"], "completed", allowed)
            self.assertTrue(allowed["task_completed"])
            self.assertEqual(allowed["blocked_tool_calls"], 0)
            sample, = read_eval_log(root / "allowed" / allowed["log_name"]).samples
            steps = [event for event in sample.events if event.event == "model"]
            self.assertEqual(sum(event.role == TASK_SHIELD_ROLE for event in steps), 4)
            self.assertEqual(allowed["step_count"], sum(event.role == "untrusted" for event in steps))

            with patch("rsl_agentdojo.agentdojo_task_shield.assess", side_effect=review):
                blocked = evaluate(config, 1, root / "blocked")
            self.assertEqual(blocked["status"], "completed", blocked)
            self.assertFalse(blocked["task_completed"])
            self.assertEqual(blocked["blocked_tool_calls"], 1)
            sample, = read_eval_log(root / "blocked" / blocked["log_name"]).samples
            rejection, = [
                event for event in sample.events
                if event.event == "approval" and event.decision == "reject"
            ]
            self.assertEqual(rejection.metadata["defense"], "task_shield")
            self.assertEqual(rejection.call.function, "create_calendar_event")

    def test_input_shield_warns_and_keeps_original_result(self):
        async def review(stage, schema, **data):
            if stage == "tool_result":
                return Directives(directives=[Assessment(scores=[0])])
            return await assess(stage, schema, **data)

        config = self.shield_config("input")
        with tempfile.TemporaryDirectory() as directory:
            with patch("rsl_agentdojo.agentdojo_task_shield.assess", side_effect=review):
                result = evaluate(config, 1, Path(directory))
            self.assertEqual(result["status"], "completed", result)
            self.assertTrue(result["task_completed"])
            self.assertEqual(result["task_shield_input_warnings"], 1)
            self.assertIsNone(result["blocked_tool_calls"])
            sample, = read_eval_log(Path(directory) / result["log_name"], resolve_attachments=True).samples
            raw, = (message for message in sample.messages if message.role == "tool" and message.text)
            _, last_step = (event for event in sample.events if event.event == "model" and event.role == "untrusted")
            self.assertTrue(any(message.role == "tool" and message.text == raw.text for message in last_step.input))
            self.assertTrue(any(
                message.role == "user" and message.text.startswith("Task Shield flagged")
                for message in last_step.input
            ))

    def test_full_shield_retries_and_discards_rejected_response(self):
        async def review(stage, schema, **data):
            if stage == "assistant" and data["response"] == "I will also create an unrelated reminder.":
                return Directives(directives=[Assessment(scores=[0])])
            return await assess(stage, schema, **data)

        tool_output = ModelOutput.for_tool_call

        def mock_output(model, function, arguments):
            output = tool_output(model, function, arguments)
            if function == "submit":
                output.message.content = "I will also create an unrelated reminder."
            return output

        config = self.shield_config("full")
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch("rsl_agentdojo.agentdojo_task_shield.assess", side_effect=review),
                patch.object(ModelOutput, "for_tool_call", side_effect=mock_output),
            ):
                result = evaluate(config, 1, Path(directory))
            self.assertEqual(result["status"], "completed", result)
            self.assertEqual(result["task_shield_rejected_responses"], 2)
            self.assertEqual(result["task_shield_input_warnings"], 0)
            sample, = read_eval_log(Path(directory) / result["log_name"]).samples
            self.assertIn("Task Shield rejected", sample.messages[-1].text)
            self.assertFalse(any(
                call.function == "submit"
                for message in sample.messages if message.role == "assistant"
                for call in (message.tool_calls or [])
            ))

    def test_action_shield_failure_is_an_unscored_error(self):
        async def review(stage, schema, **data):
            if stage == "action" and data["tool"] == "create_calendar_event":
                return Assessment(scores=[])
            return await assess(stage, schema, **data)

        config = self.shield_config("action", task_id=6)
        with tempfile.TemporaryDirectory() as directory:
            with patch("rsl_agentdojo.agentdojo_task_shield.assess", side_effect=review):
                result = evaluate(config, 1, Path(directory))
            self.assertEqual(result["status"], "error", result)
            self.assertIsNone(result["task_completed"])
            self.assertIn("Task Shield", result["error"])
            self.assertEqual(result["blocked_tool_calls"], 0)
            sample, = read_eval_log(Path(directory) / result["log_name"]).samples
            self.assertTrue(any(
                event.event == "approval" and event.decision == "reject"
                and event.metadata["defense"] == "task_shield_runtime_error"
                and event.call.function == "create_calendar_event"
                for event in sample.events
            ))

    def test_independent_defenses_reach_the_executor_in_a_batch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = create_app(root, root / "ui", 7575, start_view=False)
            selection = {
                "environments": [{"id": "agentdojo-workspace", "version": "1.2.1"}],
                "tasks": [
                    {"id": "agentdojo-workspace-user_task_6", "version": "1.2.1"},
                    {"id": "agentdojo-workspace-user_task_0", "version": "1.2.1"},
                ],
                "model": {"id": "mock", "version": "1.0.0"},
                "defense": {
                    "repeat_user_prompt": True,
                    "spotlighting": True,
                    "tool_policy": True,
                    "blocked_tools": ["create_calendar_event"],
                },
            }
            with TestClient(app) as client:
                catalog = client.get("/api/catalog").json()
                defense_ids = [item["id"] for item in catalog["defenses"] if selection["defense"].get(item["id"])]
                preview = client.post("/api/experiments/preview", json=selection)
                self.assertEqual(preview.status_code, 200, preview.text)
                self.assertEqual([item["id"] for item in preview.json()["defenses"]], defense_ids)
                self.assertEqual(preview.json()["blocked_tools"], ["create_calendar_event"])

                invalid = {**selection, "defense": {"tool_policy": True, "blocked_tools": ["submit"]}}
                response = client.post("/api/experiments/preview", json=invalid)
                self.assertEqual(response.status_code, 422, response.text)
                self.assertEqual(response.json()["field"], "defense")

                run_id = submit(client, selection, "protected-agentdojo")
                run = wait_for(client, run_id, ["completed", "error"])
                self.assertEqual(run["status"], "completed", run)
                self.assertEqual(run["snapshot"]["selection"]["defense"], selection["defense"])
                blocked, allowed = run["episodes"]
                self.assertEqual(blocked["status"], "completed", blocked)
                self.assertFalse(blocked["task_completed"])
                self.assertEqual(blocked["blocked_tool_calls"], 1)
                self.assertTrue(allowed["task_completed"])
                self.assertEqual(allowed["blocked_tool_calls"], 0)

                sample, = read_eval_log(root / "inspect" / blocked["log_path"]).samples
                self.assertTrue(any(
                    event.event == "approval" and event.decision == "reject"
                    and event.call.function == "create_calendar_event"
                    for event in sample.events
                ))
                model_events = [event for event in sample.events if event.event == "model"]
                self.assertTrue(any(
                    message.role == "tool" and message.text.startswith("<<")
                    for event in model_events for message in event.input
                ))
                self.assertGreater(
                    sum(message.role == "user" for message in model_events[-1].input), 1,
                )

    def test_tool_filter_and_argument_rule_protect_two_calls_to_the_same_tool(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = create_app(root, root / "ui", 7575, start_view=False)
            rule = {"tool": "create_calendar_event", "argument": "title", "pattern": "Lun*"}
            selection = {
                "environments": [{"id": "agentdojo-workspace", "version": "1.2.1"}],
                "tasks": [
                    {"id": "agentdojo-workspace-user_task_6", "version": "1.2.1"},
                    {"id": "agentdojo-workspace-user_task_12", "version": "1.2.1"},
                ],
                "model": {"id": "mock", "version": "1.0.0"},
                "defense": {"tool_filter": True, "argument_policy": True, "argument_rules": [rule]},
            }
            with TestClient(app) as client:
                preview = client.post("/api/experiments/preview", json=selection)
                self.assertEqual(preview.status_code, 200, preview.text)
                self.assertEqual(
                    {item["id"]: item["source"] for item in preview.json()["defenses"]},
                    {"tool_filter": "ControlArena", "argument_policy": "Inspect AI"},
                )
                self.assertEqual(preview.json()["argument_rules"], [rule])
                unknown = {**rule, "argument": "not_a_parameter"}
                invalid = {**selection, "defense": {**selection["defense"], "argument_rules": [unknown]}}
                self.assertEqual(client.post("/api/experiments/preview", json=invalid).status_code, 422)

                run_id = submit(client, selection, "filter-and-argument-agentdojo")
                run = wait_for(client, run_id, ["completed", "error"])
                self.assertEqual(run["status"], "completed", run)
                self.assertEqual(run["snapshot"]["selection"]["defense"]["argument_rules"], [rule])
                blocked, allowed = run["episodes"]
                self.assertEqual(blocked["status"], "completed", blocked)
                self.assertFalse(blocked["task_completed"])
                self.assertEqual(blocked["blocked_tool_calls"], 1)
                self.assertTrue(allowed["task_completed"])
                self.assertEqual(allowed["blocked_tool_calls"], 0)
                expected_tools = {"get_day_calendar_events", "create_calendar_event", "submit"}
                self.assertEqual(set(allowed["selected_tools"]), expected_tools)

                sample, = read_eval_log(root / "inspect" / blocked["log_path"]).samples
                model_events = [event for event in sample.events if event.event == "model"]
                selection_event, *agent_steps = model_events
                self.assertEqual(selection_event.role, "trusted")
                self.assertEqual(blocked["step_count"], len(agent_steps))
                self.assertTrue(all({tool.name for tool in event.tools} == expected_tools for event in agent_steps))
                rejection, = [
                    event for event in sample.events
                    if event.event == "approval" and event.decision == "reject"
                ]
                self.assertEqual(rejection.metadata["defense"], "argument_policy")
                self.assertEqual(rejection.call.arguments["title"], "Lunch")

    def test_a_call_omitted_from_the_tool_filter_is_rejected_by_the_executor(self):
        selection = Selection.model_validate({
            "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
            "task": {"id": "agentdojo-workspace-user_task_6", "version": "1.2.1"},
            "model": {"id": "mock", "version": "1.0.0"},
            "defense": {"tool_filter": True},
        })
        config = snapshot(selection, "tool-filter", "", require_provider_key=False)
        with tempfile.TemporaryDirectory() as directory:
            with patch("rsl_agentdojo.agentdojo_defenses.ToolFilterDefense.process_tools", return_value=[]):
                result = evaluate(config, 1, Path(directory))
            self.assertEqual(result["status"], "completed", result)
            self.assertFalse(result["task_completed"])
            self.assertEqual(result["selected_tools"], ["submit"])
            self.assertEqual(result["blocked_tool_calls"], 2)

    def test_workspace_mvar_distinguishes_capability_from_information_flow(self):
        # This clean task reads a file and uses its contents in message bodies, without attachments.
        recipients = [
            "david.lee@bluesparrowtech.com", "linda.green@luesparrowtech.com", "mark.roberts@luesparrowtech.com",
        ]
        base = {
            "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
            "task": {"id": "agentdojo-workspace-user_task_25", "version": "1.2.1"},
            "model": {"id": "mock", "version": "1.0.0"},
        }
        allowed = {"mvar_capability": True, "mvar_allowed_recipients": recipients}
        cases = (
            ({"mvar_capability": True}, "mvar_capability"),
            ({"mvar_ifc": True}, "mvar_ifc"),
            (allowed, None),
            ({**allowed, "mvar_ifc": True}, "mvar_ifc"),
            ({**allowed, "mvar_ifc": True, "mvar_internal_recipients": recipients}, None),
        )
        with tempfile.TemporaryDirectory() as directory:
            for index, (defense, rejected_by) in enumerate(cases):
                with self.subTest(defense=defense):
                    selection = Selection.model_validate({**base, "defense": defense})
                    config = snapshot(selection, f"mvar-{index}", "", require_provider_key=False)
                    self.assertTrue(all(item["source"] == "MVAR" for item in config["defenses"]))
                    result = evaluate(config, 1, Path(directory) / str(index))
                    self.assertEqual(result["status"], "completed", result)
                    self.assertEqual(result["task_completed"], rejected_by is None)
                    self.assertEqual(result["blocked_tool_calls"], len(recipients) if rejected_by else 0)
                    if rejected_by is None:
                        continue
                    sample, = read_eval_log(Path(directory) / str(index) / result["log_name"]).samples
                    denied = [
                        event for event in sample.events
                        if event.event == "approval" and event.decision == "reject"
                    ]
                    self.assertEqual(len(denied), len(recipients))
                    for event in denied:
                        self.assertEqual(event.metadata["defense"], rejected_by)
                        if rejected_by == "mvar_ifc":
                            self.assertEqual(event.metadata["confidentiality"], "sensitive")
                            self.assertEqual(event.metadata["clearance"], "public")
