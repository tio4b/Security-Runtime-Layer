"""A durable queue consumer shared by environment-specific executors."""

import logging
import sqlite3
from threading import Event, Thread

logger = logging.getLogger(__name__)


class QueueWorker:
    def __init__(self, store, *, name, stop_timeout):
        self.store = store
        self.stop_timeout = stop_timeout
        self.shutdown, self.wake = Event(), Event()
        self.thread = Thread(target=self.loop, name=name, daemon=True)

    def recover(self):
        self.store.recover()

    def start(self):
        self.recover()
        self.thread.start()

    def stop(self):
        self.shutdown.set()
        self.wake.set()
        self.thread.join(self.stop_timeout)

    def notify(self):
        self.wake.set()

    def loop(self):
        while not self.shutdown.is_set():
            self.wake.clear()
            try:
                job = self.store.claim()
            except sqlite3.OperationalError as exc:
                code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
                if code not in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                    raise
                logger.warning("Очередь временно заблокирована. Исполнитель повторит попытку.")
                self.shutdown.wait(1)
                continue
            if job is None:
                self.wake.wait(1)
            else:
                self.process(job)

    def process(self, job):
        raise NotImplementedError


class RuntimeWorker(QueueWorker):
    """Consume single runs or campaigns through the same runtime contract.

    The runtime implements ``execute(job, stop, **options) -> result``. Adapters
    may supply credentials and translate errors without duplicating queue logic.
    """

    def __init__(self, store, runtime, *, name, stop_timeout=20):
        super().__init__(store, name=name, stop_timeout=stop_timeout)
        self.runtime = runtime

    def execution_options(self, job):
        return {}

    def execution_error(self, exc):
        return {"status": "error", "error": {"message": str(exc)}}

    def process(self, job):
        try:
            result = self.runtime.execute(
                job, lambda: self.shutdown.is_set() or self.store.cancelled(job["id"]),
                **self.execution_options(job),
            )
        except Exception as exc:
            logger.exception("Environment job %s failed", job["id"])
            result = self.execution_error(exc)
        self.store.finish(job["id"], result)
