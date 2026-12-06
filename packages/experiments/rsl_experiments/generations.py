"""Parallel attempts with a strict barrier between adaptive generations.

Only the coordinator applies updates. Environment callbacks own prompts, budgets,
scores, selection and checkpoints; this module never interprets their contents.
"""

from concurrent.futures import ThreadPoolExecutor
from queue import Empty, Queue


class GenerationPool:
    def __init__(self, max_workers, *, thread_name_prefix=""):
        self.executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix=thread_name_prefix,
        )

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        self.executor.shutdown(wait=True, cancel_futures=True)

    def run(self, attempts, execute, *, on_result, on_update=None, on_idle=None):
        """Complete one generation before returning.

        ``execute(attempt, publish)`` runs on a worker; ``publish(kind, value)``
        queues intermediate progress. ``on_result(attempt, future, remaining)``
        handles success and failure on the coordinator, in completion order.
        Callbacks may persist domain-specific state without cross-thread writes.
        """
        updates = Queue()
        for attempt in attempts:
            def publish(kind, value, entry=attempt):
                updates.put((entry, kind, value))

            future = self.executor.submit(execute, attempt, publish)
            future.add_done_callback(
                lambda done, entry=attempt: updates.put((entry, None, done))
            )
        remaining = len(attempts)
        while remaining:
            try:
                attempt, kind, value = updates.get(timeout=0.1)
            except Empty:
                if on_idle is not None:
                    on_idle()
                continue
            if kind is None:
                remaining -= 1
                on_result(attempt, value, remaining)
            elif on_update is not None:
                on_update(attempt, kind, value)

    def generations(self, count, *, stop, prepare, execute, on_result,
                    on_update=None, on_idle=None, on_generation=None):
        for number in range(1, count + 1):
            if stop():
                break
            attempts = prepare(number)
            self.run(attempts, execute, on_result=on_result,
                     on_update=on_update, on_idle=on_idle)
            if on_generation is not None:
                on_generation(number, attempts)
