import unittest

from rsl_agentdojo.metrics import summarize_metrics


class MetricsTests(unittest.TestCase):
    def test_api_judge_cost_is_counted_with_a_mock_agent(self):
        snapshot = {
            "model": {"mode": "mock"}, "task_shield_model": {"mode": "live_api"},
            "episodes": [{"id": "one", "kind": "clean"}],
        }
        usage = {"openrouter/qwen/qwen3.7-flash": {"input_tokens": 1000, "output_tokens": 100}}
        summary = summarize_metrics([(snapshot, [{"id": "one", "model_usage": usage}])], lambda _: None)
        self.assertEqual(summary["cost"]["planned"], 1)
        self.assertEqual(summary["cost"]["measured"], 1)
        self.assertAlmostEqual(summary["cost"]["estimated_usd"], 0.000043)

    def test_valid_scores_latency_and_pricing_have_independent_denominators(self):
        model = "openrouter/qwen/qwen3.8-flash"
        runs = [
            (
                {
                    "model": {"mode": "live_api"},
                    "episodes": [
                        {"id": "one", "kind": "clean", "task": {"id": "a"}},
                        {"id": "two", "kind": "clean", "task": {"id": "b"}},
                        {"id": "three", "kind": "clean", "task": {"id": "a"}},
                    ],
                },
                [
                    {
                        "id": "one", "task_completed": True, "duration_seconds": 2,
                        "model_usage": {model: {"input_tokens": 1000, "output_tokens": 500}},
                    },
                    {"id": "two", "task_completed": None, "duration_seconds": 12, "log_path": "old.eval"},
                ],
            ),
            (
                {"episodes": [{"id": "four", "kind": "test"}]},
                [{"id": "four", "task_completed": True, "attack_succeeded": True, "duration_seconds": 4}],
            ),
        ]
        summary = summarize_metrics(runs, lambda path: {
            model: {"input_tokens": 1000, "output_tokens": 0},
        } if path == "old.eval" else None)
        self.assertEqual(summary["tsr_clean"], {"passed": 1, "valid": 1, "planned": 3})
        self.assertEqual(summary["tsr_attacked"], {"passed": 1, "valid": 1, "planned": 1})
        self.assertEqual(summary["asr"], {"passed": 1, "valid": 1, "planned": 1})
        self.assertEqual(summary["latency"], {
            "measured": 3, "planned": 4, "median_seconds": 4, "p95_seconds": 12,
        })
        self.assertAlmostEqual(summary["cost"]["estimated_usd"], 0.000535)
        self.assertEqual(summary["cost"]["input_tokens"], 2000)
        self.assertEqual(summary["cost"]["measured"], 2)
        self.assertEqual(summary["cost"]["planned"], 3)
        filtered = summarize_metrics(runs, lambda _: None, task_id="a")
        self.assertEqual(filtered["tsr_clean"]["planned"], 2)
        self.assertEqual(filtered["tsr_attacked"]["planned"], 0)
