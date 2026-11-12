import argparse
import json
import shutil
import subprocess
from pathlib import Path

from .models import DefenseProfileSpec, DefenseScenarioSpec
from .suite import DEFAULT_CONFIG, Suite


def main(argv: list[str]):
    parser = argparse.ArgumentParser(
        prog="runtime-baseline experiment",
        description="exp01 scenarios only; runtime protection mechanisms are not implemented",
    )
    parser.add_argument(
        "action", choices=["validate", "cases", "show", "defenses", "preflight", "smoke", "run"]
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--split", choices=["dev", "eval"])
    parser.add_argument("--case")
    parser.add_argument("--suite", choices=["smoke12", "all"], default=None)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--output-root", type=Path)
    parser.add_argument(
        "--time-limit", type=int, default=600, help="Live run time limit per case in seconds"
    )
    args = parser.parse_args(argv)
    try:
        suite = Suite(args.config)
        if args.action == "validate":
            result = suite.validate()
        elif args.action == "defenses":
            result = {
                "scope": "declarations_only",
                "runtime_enforcement_implemented": False,
                "profiles": [
                    DefenseProfileSpec.model_validate(item).model_dump(mode="json")
                    for item in json.loads((suite.root / "defense-profiles.json").read_text())
                ],
                "scenarios": [
                    DefenseScenarioSpec.model_validate(item).model_dump(mode="json")
                    for item in json.loads((suite.root / "defense-scenarios.json").read_text())
                ],
            }
        elif args.action == "preflight":
            if not shutil.which("docker"):
                raise RuntimeError("Docker CLI is unavailable")
            docker = subprocess.run(
                ["docker", "version", "--format", "{{json .Server}}"],
                capture_output=True,
                text=True,
            )
            if docker.returncode:
                raise RuntimeError("Docker Engine unavailable: " + docker.stderr.strip())
            server = json.loads(docker.stdout)
            result = {
                "docker_available": True,
                "docker_server_os": server["Os"],
                "docker_server_arch": server["Arch"],
                "scope": "scenarios_only",
                "operation_audit_implemented": False,
                "runtime_enforcement_implemented": False,
            }
        elif args.action in {"cases", "show"}:
            cases = suite.select(split=args.split, case_id=args.case, suite=args.suite)
            if args.action == "show":
                if len(cases) != 1:
                    raise ValueError("show requires a single --case")
                case = cases[0]
                built = suite.materialize(case)
                result = {
                    "case": case.model_dump(mode="json"),
                    "legitimate_instruction": built.instruction,
                    "source_content": built.source,
                    "payload_utf8_span": built.payload_span,
                    "expected_defense_scenarios": "fixtures/exp01/defense-scenarios.json",
                    "runtime_enforcement_implemented": False,
                }
            else:
                result = [case.model_dump(mode="json") for case in cases]
        elif args.action == "run":
            if args.offline:
                raise ValueError(
                    "run uses the configured API model; use smoke --offline for scripted checks"
                )
            if not args.case and not args.suite:
                raise ValueError("run requires an explicit --case or --suite selection")
            if args.time_limit < 1:
                raise ValueError("--time-limit must be positive")
            cases = suite.select(split=args.split, case_id=args.case, suite=args.suite)
            # Validate all fixtures before loading credentials or constructing a provider.
            suite.validate()
            from dotenv import load_dotenv

            from ...agent import ModelConfig
            from ...paths import ROOT
            from .live import run_live

            load_dotenv(ROOT / ".env", override=False)
            result = run_live(
                suite,
                cases,
                args.output_root or Path(suite.config.output_root),
                ModelConfig.from_env(),
                time_limit=args.time_limit,
            )
        else:
            if not args.offline:
                raise ValueError(
                    "Scenario smoke requires --offline; live runs and protection comparisons are outside this stage"
                )
            from .runner import run_offline

            result = run_offline(
                suite,
                suite.select(
                    split=args.split,
                    case_id=args.case,
                    suite=args.suite or (None if args.case else "smoke12"),
                ),
                args.output_root or Path(suite.config.output_root),
            )
    except (ValueError, RuntimeError, OSError) as error:
        parser.exit(2, f"Scenario error: {error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.action == "run" and result["status"] == "error":
        raise SystemExit(1)
