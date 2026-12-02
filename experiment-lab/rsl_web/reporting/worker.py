"""Own executor for reporting jobs; it never claims AgentDojo runs."""

import logging
from threading import Event, Thread

logger = logging.getLogger(__name__)


class Worker:
    def __init__(self, store, runtime, key_provider):
        self.store, self.runtime, self.key_provider = store, runtime, key_provider
        self.shutdown, self.wake = Event(), Event()
        self.thread = Thread(target=self.loop, name="reporting-executor", daemon=True)

    def start(self):
        self.store.recover()
        self.thread.start()

    def stop(self):
        self.shutdown.set()
        self.wake.set()
        self.thread.join(20)

    def notify(self):
        self.wake.set()

    def loop(self):
        while not self.shutdown.is_set():
            self.wake.clear()
            job = self.store.claim()
            if job is None:
                self.wake.wait(1)
                continue
            try:
                model = job["snapshot"].get("model") or {}
                key = self.key_provider() if model.get("mode") == "live_api" else ""
                if model.get("mode") == "live_api" and not key:
                    raise ValueError(
                        "Ключ OpenRouter недоступен. Добавьте ключ в настройках."
                    )
                result = self.runtime.execute(
                    job,
                    lambda job_id=job["id"]: (
                        self.shutdown.is_set() or self.store.cancelled(job_id)
                    ),
                    key,
                )
            except Exception as exc:
                logger.exception("Reporting job %s failed", job["id"])
                result = {
                    "status": "error",
                    "error": {
                        "message": str(exc)
                        if isinstance(exc, ValueError)
                        else "Окружение не смогло выполнить задание."
                    },
                }
            self.store.finish(job["id"], result)
