"""Own executor for reporting jobs; it never claims AgentDojo runs."""

from rsl_experiments.worker import RuntimeWorker


class Worker(RuntimeWorker):
    def __init__(self, store, runtime, key_provider):
        super().__init__(store, runtime, name="reporting-executor")
        self.key_provider = key_provider

    def execution_options(self, job):
        model = job["snapshot"].get("model") or {}
        key = self.key_provider() if model.get("mode") == "live_api" else ""
        if model.get("mode") == "live_api" and not key:
            raise ValueError(
                "Ключ OpenRouter недоступен. Добавьте ключ в настройках."
            )
        return {"key": key}

    def execution_error(self, exc):
        return {
            "status": "error",
            "error": {
                "message": str(exc)
                if isinstance(exc, ValueError)
                else "Окружение не смогло выполнить задание."
            },
        }
