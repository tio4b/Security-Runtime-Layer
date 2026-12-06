"""Exercise the shared runner with an environment unrelated to either benchmark."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from threading import Barrier, Event, get_ident

from rsl_experiments.generations import GenerationPool
from rsl_experiments.jobs import Conflict, JobStore, Missing
from rsl_experiments.process import run_json_process
from rsl_experiments.worker import RuntimeWorker


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = JobStore(self.root / "jobs.sqlite3")

    def test_single_and_campaign_jobs_use_one_runtime_and_preserve_results(self):
        completed = Event()
        seen = []

        class Runtime:
            def execute(_self, job, stop):
                self.assertFalse(stop())
                seen.append(job["kind"])
                if job["kind"] == "campaign":
                    completed.set()
                return {"status": "completed", "artifact": job["snapshot"]["artifact"]}

        single = self.store.create("run", {}, {"artifact": "single-result"}, "single")
        campaign = self.store.create("campaign", {}, {"artifact": "series-result"}, "series")
        worker = RuntimeWorker(self.store, Runtime(), name="test-environment")
        worker.start()
        self.assertTrue(completed.wait(3))
        worker.stop()
        self.assertEqual(seen, ["run", "campaign"])
        for job_id, artifact in ((single, "single-result"), (campaign, "series-result")):
            run = self.store.detail(job_id)
            self.assertEqual(run["status"], "completed")
            self.assertEqual(run["result"]["artifact"], artifact)
            self.assertIsNotNone(run["finished_at"])

    def test_idempotency_cancellation_and_restart_keep_the_existing_schema(self):
        first = self.store.create("run", {"task": "a"}, {}, "key")
        self.assertEqual(first, self.store.create("run", {"task": "a"}, {}, "key"))
        with self.assertRaises(Conflict):
            self.store.create("run", {"task": "b"}, {}, "key")
        second = self.store.create("campaign", {}, {}, "key")
        with self.assertRaises(Missing):
            self.store.cancel(second)
        self.assertEqual(self.store.claim()["id"], first)
        self.assertEqual(self.store.cancel(first), "stopping")
        self.store.finish(first, {"status": "completed", "partial": True})
        self.assertEqual(self.store.detail(first)["status"], "stopped")
        self.assertTrue(self.store.detail(first)["result"]["partial"])
        self.assertEqual(self.store.claim()["id"], second)
        queued = self.store.create("run", {}, {}, "queued")
        restarted = JobStore(self.store.path)
        restarted.recover()
        self.assertEqual(restarted.detail(second)["status"], "interrupted")
        self.assertEqual(restarted.detail(queued)["status"], "queued")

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

    def test_process_receives_json_and_retains_its_journal(self):
        log = self.root / "execution.log"
        code, stopped = run_json_process(
            [sys.executable, "-c", "import json,sys; print(json.dumps(json.load(sys.stdin)))"],
            {"task": "new-environment", "attempt": 1}, log, lambda: False, 5,
            cwd=self.root, env={},
        )
        self.assertEqual(code, 0)
        self.assertFalse(stopped)
        self.assertEqual(json.loads(log.read_text()), {"task": "new-environment", "attempt": 1})

    def test_runtime_failure_is_saved_and_does_not_stop_the_queue(self):
        class Runtime:
            def execute(_self, job, stop):
                raise ValueError("failed attempt")

        run = self.store.create("run", {}, {})
        worker = RuntimeWorker(self.store, Runtime(), name="test-failure")
        with self.assertLogs("rsl_experiments.worker", level="ERROR"):
            worker.process(self.store.claim())
        self.assertEqual(self.store.detail(run)["status"], "error")
        self.assertEqual(self.store.detail(run)["error"], "failed attempt")
