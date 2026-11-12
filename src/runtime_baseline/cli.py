import argparse
import asyncio
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

from .backend import ComposeBackend
from .environment import Environment
from .paths import ROOT
from .tasks import TASKS


async def infrastructure(action: str, project: str):
    backend = ComposeBackend(project)
    if action == "build":
        await backend.build()
    elif action in ("up", "reset"):
        await Environment(backend).reset()
    elif action == "down":
        await backend.stop()
    print(json.dumps({"status": "ok", "action": action, "project": project}))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "experiment":
        from .experiments.exp01.cli import main as experiment_main

        return experiment_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description="Isolated ControlArena HONEST baseline")
    parser.add_argument(
        "command", choices=["build", "up", "reset", "down", "tasks", "smoke", "run"]
    )
    parser.add_argument("--project", default="baseline-dev")
    parser.add_argument("--task", choices=[task.id for task in TASKS])
    parser.add_argument("--log-dir", default=None)
    args = parser.parse_args()
    if args.command in {"build", "up", "reset", "down"}:
        asyncio.run(infrastructure(args.command, args.project))
    elif args.command == "tasks":
        print(json.dumps([task.model_dump() for task in TASKS], indent=2))
    elif args.command == "smoke":
        from .smoke import run_smoke

        print(json.dumps(run_smoke(Path(args.log_dir or "logs/smoke")), indent=2))
    elif args.command == "run":
        from inspect_ai import eval

        from .agent import ModelConfig, honest_task

        # Only an explicit real-model command loads credentials.
        load_dotenv(ROOT / ".env", override=False)
        config = ModelConfig.from_env()
        model = config.get_model()
        directory = Path(args.log_dir or config.log_dir)
        task = honest_task(model, log_dir=directory, task_id=args.task, max_steps=config.max_steps)
        logs = eval(
            task,
            model=model,
            log_dir=str(directory / "inspect"),
            max_samples=1,
            fail_on_error=True,
            time_limit=600,
        )
        if any(log.status != "success" for log in logs):
            raise SystemExit("Model run did not finish successfully; inspect the logs")


if __name__ == "__main__":
    main()
