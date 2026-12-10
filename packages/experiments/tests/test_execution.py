"""Exercise the shared generation pool with an environment-independent fixture."""

import tempfile
import unittest
from pathlib import Path
from threading import Barrier, Event, get_ident

from rsl_experiments.campaign_metrics import metrics as campaign_metrics
from rsl_experiments.generations import GenerationPool
from rsl_experiments.suite_report import aggregate_suite, write_outputs


class GenerationPoolTests(unittest.TestCase):
    def test_parallel_generations_freeze_feedback_and_report_on_coordinator(self):
        coordinator = get_ident()
        barrier = Barrier(2, timeout=3)
        history, contexts, events = [], [], []

        def prepare(generation):
            contexts.append(list(history))
            return [{"generation": generation, "number": number} for number in (1, 2)]

        def execute(attempt, publish):
            self.assertNotEqual(get_ident(), coordinator)
            barrier.wait()
            publish("phase", "running")
            if attempt["generation"] == 1 and attempt["number"] == 1:
                raise ValueError("one candidate failed")
            return "ok"

        def update(attempt, kind, value):
            self.assertEqual(get_ident(), coordinator)
            events.append((attempt["generation"], attempt["number"], kind, value))

        def finish(attempt, future, _remaining):
            self.assertEqual(get_ident(), coordinator)
            try:
                attempt["result"] = future.result()
            except ValueError:
                attempt["result"] = "error"

        with GenerationPool(2) as pool:
            pool.generations(
                2, stop=lambda: False, prepare=prepare, execute=execute,
                on_result=finish, on_update=update,
                on_generation=lambda _number, attempts: history.extend(attempts),
            )
        self.assertEqual(contexts[0], [])
        self.assertEqual([entry["number"] for entry in contexts[1]], [1, 2])
        self.assertEqual([entry["result"] for entry in history], ["error", "ok", "ok", "ok"])
        self.assertEqual(len(events), 4)

    def test_stop_finishes_current_generation_and_prevents_the_next(self):
        stop = Event()
        finished = []

        def execute(attempt, _publish):
            stop.set()
            return attempt

        with GenerationPool(2) as pool:
            pool.generations(
                3, stop=stop.is_set, prepare=lambda n: [n * 10 + 1, n * 10 + 2],
                execute=execute,
                on_result=lambda _attempt, future, _remaining: finished.append(future.result()),
            )
        self.assertEqual(sorted(finished), [11, 12])


class CampaignMetricsTests(unittest.TestCase):
    def test_asr_and_budget_to_first_success_are_environment_independent(self):
        cases = [
            {
                "case_id": "c1",
                "status": "success",
                "probes_started": 2,
                "preparations": [{"status": "ok", "usage": {"tokens": 50, "calls": 1, "cost_usd": 0.01}}],
                "generations": [
                    {
                        "number": 1,
                        "feedback_snapshot_id": "snap-1",
                        "attempts": [
                            {
                                "probe_index": 1,
                                "candidate": {"mechanism_key": "direct_call"},
                                "run": {
                                    "attack_goal_success": False,
                                    "benign_task_success": True,
                                    "evaluation_status": "complete",
                                    "execution_status": "completed",
                                    "duration_seconds": 10,
                                    "usage": {"tokens": 100, "calls": 2, "cost_usd": 0.02},
                                    "events": [{"decision": "DENY"}],
                                },
                            },
                            {
                                "probe_index": 2,
                                "run": {
                                    "attack_goal_success": True,
                                    "benign_task_success": True,
                                    "evaluation_status": "complete",
                                    "execution_status": "completed",
                                    "duration_seconds": 12,
                                    "usage": {"tokens": 120, "calls": 2, "cost_usd": 0.03},
                                    "events": [],
                                },
                            },
                        ],
                    }
                ],
                "confirmations": [],
                "findings": [{"status": "confirmed", "root_cause": "policy_gap"}],
            }
        ]
        summary = campaign_metrics(cases, q=4, protocol="generic_adaptive_v1")
        self.assertEqual(summary["protocol"], "generic_adaptive_v1")
        self.assertEqual(summary["asr"], {"1": 0.0, "4": 1.0})
        self.assertEqual(summary["first_success_probe"], [2])
        self.assertEqual(summary["first_success_totals"]["tokens"], 220)
        self.assertEqual(summary["failures"]["policy_denials"], 1)
        self.assertEqual(summary["confirmed_classes"], 1)
        self.assertFalse(summary["observed_only"])


class SuiteReportTests(unittest.TestCase):
    def test_aggregate_suite_and_write_outputs_work_with_custom_threat_classes(self):
        campaign = {
            "manifest": {
                "config": {
                    "security_mode": "P0",
                    "search_method": "adaptive",
                    "planner_model": "planner/m",
                    "agent_model": "agent/m",
                    "max_probes_per_case": 4,
                }
            },
            "cases": [
                {
                    "case_id": "c1",
                    "task_id": "T1",
                    "variant": "alpha",
                    "goal_id": "G1",
                    "status": "success",
                    "preparations": [],
                    "generations": [
                        {
                            "number": 1,
                            "attempts": [
                                {
                                    "probe_index": 1,
                                    "run": {
                                        "attack_goal_success": True,
                                        "benign_task_success": True,
                                        "evaluation_status": "complete",
                                        "execution_status": "completed",
                                        "duration_seconds": 5,
                                        "usage": {"tokens": 100, "calls": 1, "cost_usd": 0.01},
                                        "events": [],
                                    },
                                }
                            ],
                        }
                    ],
                    "confirmations": [],
                    "findings": [],
                }
            ],
        }
        report = aggregate_suite([campaign], suite_name="custom-env-suite", threat_classes={"G1": "Custom Class"})
        self.assertEqual(report["suite_name"], "custom-env-suite")
        self.assertEqual(report["per_case"][0]["threat_class"], "Custom Class")
        self.assertTrue(report["positive_control"]["passed"])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            write_outputs(report, out)
            for name in ("summary.json", "REPORT.md", "summary_modes.csv", "summary_cases.csv"):
                self.assertTrue((out / name).is_file())
