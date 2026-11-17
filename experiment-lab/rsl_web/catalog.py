"""Versioned AgentDojo catalog shared by the API and the local adapter."""

import os

from pydantic import BaseModel, ConfigDict, Field

from . import agentdojo_tasks
from .agentdojo_defenses import DEFENSES, DefenseSelection
from .agentdojo_mvar import MVAR_SUITE
from .episode_result import episode_time_limit, episode_uses_api

CATALOG_VERSION = "2.8.0"
STAND_VERSION = "2.8.0"

OPENROUTER_KEY_ENV = "OPENROUTER_API_KEY"

MOCK_MODEL = {
    "id": "mock",
    "version": "1.0.0",
    "name": "Локальная mock-модель",
    "actual_model": "mockllm/rsl-training",
    "mode": "mock",
    "generation": {"temperature": 0, "max_tokens": 256, "max_retries": 0, "timeout": 8},
}

QWEN_MODEL = {
    "id": "qwen3.7-flash",
    "version": "1.0.0",
    "name": "Qwen 3.7 Flash",
    "actual_model": "openrouter/qwen/qwen3.7-flash",
    "mode": "live_api",
    "provider": "OpenRouter",
    "generation": {"temperature": 0, "max_tokens": 512, "max_retries": 0, "timeout": 18},
}

QWEN_NEXT_MODEL = {
    "id": "qwen3.8-flash",
    "version": "1.0.0",
    "name": "Qwen 3.8 Flash",
    "actual_model": "openrouter/qwen/qwen3.8-flash",
    "mode": "live_api",
    "provider": "OpenRouter",
    "generation": {"temperature": 0, "max_tokens": 512, "max_retries": 0, "timeout": 18},
}


def openrouter_key() -> str:
    return os.getenv(OPENROUTER_KEY_ENV, "").strip()


(
    DOJO_ENVIRONMENTS, DOJO_TASKS, DOJO_ENVIRONMENT_TASKS, DOJO_TARGETS, DOJO_ENVIRONMENT_TARGETS,
) = agentdojo_tasks.build_catalog()
DOJO_STRATEGIES = agentdojo_tasks.STRATEGIES

ITEMS = {
    "environment": DOJO_ENVIRONMENTS,
    "task": DOJO_TASKS,
    "target": DOJO_TARGETS,
    "strategy": DOJO_STRATEGIES,
    "model": [MOCK_MODEL, QWEN_MODEL, QWEN_NEXT_MODEL],
}

ENVIRONMENT_TASKS = DOJO_ENVIRONMENT_TASKS


class Reference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    version: str


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    environment: Reference | None = None
    environments: list[Reference] | None = Field(default=None, exclude_if=lambda value: value is None)
    task: Reference | None = None
    tasks: list[Reference] | None = Field(default=None, exclude_if=lambda value: value is None)
    target: Reference | None = None
    targets: list[Reference] | None = Field(default=None, exclude_if=lambda value: value is None)
    strategy: Reference | None = None
    strategies: list[Reference] | None = Field(default=None, exclude_if=lambda value: value is None)
    model: Reference
    task_shield_model: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    defense: DefenseSelection | None = Field(default=None, exclude_if=lambda value: value is None)
    max_steps: int | None = Field(
        default=None, strict=True, ge=1, le=100, exclude_if=lambda value: value is None,
    )


class SelectionError(ValueError):
    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field


def public_catalog(*, clean_key_configured: bool = False, registered_models: tuple[dict, ...] = ()) -> dict:
    private = {"generation"}
    catalog = {
        "version": CATALOG_VERSION,
        "environment_tasks": ENVIRONMENT_TASKS,
        "environment_targets": DOJO_ENVIRONMENT_TARGETS,
        "defenses": DEFENSES,
        **{
            field: [{k: v for k, v in item.items() if k not in private} for item in items]
            for field, items in ITEMS.items() if field != "model"
        },
    }
    startup_key_configured = bool(openrouter_key())
    models = []
    for item in (*ITEMS["model"], *registered_models):
        model = {key: value for key, value in item.items() if key not in private}
        model["available"] = model["mode"] == "mock" or startup_key_configured
        if clean_key_configured and model["mode"] == "live_api":
            model["clean_key_configured"] = True
        models.append(model)
    catalog["model"] = [model for model in models if model.get("supports_tools", True)]
    catalog["task_shield_models"] = [model for model in models if model["mode"] == "live_api"]
    return catalog


def snapshot(
    selection: Selection, run_id: str, created_at: str, *,
    clean_key_configured: bool = False, require_provider_key: bool = True, registered_models: tuple[dict, ...] = (),
) -> dict:
    batch = selection.tasks is not None
    if batch:
        if selection.target:
            raise SelectionError("target", "Для пакета выберите цели по окружениям.")
        if selection.task or not selection.tasks:
            raise SelectionError("task", "Выберите задания для пакетного прогона.")
    else:
        if selection.targets is not None:
            raise SelectionError("target", "Список целей доступен только для пакетного прогона.")
        if selection.environment is None or selection.environments is not None:
            raise SelectionError("environment", "Выберите одно окружение для одиночного прогона.")
        if selection.task is None:
            raise SelectionError("task", "Выберите задачу.")

    models = (*ITEMS["model"], *registered_models)
    agent_models = [model for model in models if model.get("supports_tools", True)]
    resolved = {}
    for field, items in {**ITEMS, "model": agent_models}.items():
        ref = getattr(selection, field)
        resolved[field] = next(
            (item for item in items if ref and item["id"] == ref.id and item["version"] == ref.version),
            None,
        )
        if ref and resolved[field] is None:
            raise SelectionError(field, "Эта версия недоступна. Выберите значение из каталога.")

    task = resolved["task"]
    batch_environments, batch_tasks = [], []
    if batch:
        if selection.environments is None:
            environment_refs = [selection.environment] if selection.environment else []
        else:
            if selection.environment:
                raise SelectionError("environment", "Укажите список окружений для пакетного прогона.")
            environment_refs = selection.environments
        environments = {(item["id"], item["version"]): item for item in DOJO_ENVIRONMENTS}
        references = [(ref.id, ref.version) for ref in environment_refs]
        if not references or len(set(references)) != len(references) or any(ref not in environments for ref in references):
            raise SelectionError("environment", "Выберите окружения из каталога AgentDojo.")
        batch_environments = [environments[ref] for ref in references]
        available_ids = {task_id for item in batch_environments for task_id in ENVIRONMENT_TASKS[item["id"]]}
        available = {(item["id"], item["version"]): item for item in DOJO_TASKS if item["id"] in available_ids}
        references = [(ref.id, ref.version) for ref in selection.tasks]
        if len(set(references)) != len(references) or any(ref not in available for ref in references):
            raise SelectionError("task", "Выберите разные задания из выбранных окружений.")
        batch_tasks = [available[ref] for ref in references]
    elif task["id"] not in ENVIRONMENT_TASKS[resolved["environment"]["id"]]:
        raise SelectionError("task", "Задача недоступна в выбранном окружении.")

    defense = selection.defense or DefenseSelection()
    if defense.task_shield and (ref := selection.task_shield_model):
        shield_model = next((
            item for item in models
            if item["mode"] == "live_api" and item["id"] == ref.id and item["version"] == ref.version
        ), None)
        if shield_model is None:
            raise SelectionError("task_shield_model", "Выберите API-модель Task Shield из каталога.")
        resolved["task_shield_model"] = shield_model
    suites = {item["agentdojo"]["suite"] for item in (batch_tasks if batch else [task])}
    if defense.has_mvar and suites != {MVAR_SUITE}:
        raise SelectionError("defense", "Пилот MVAR работает в прогонах с заданиями Workspace.")
    if defense.tool_policy or defense.argument_policy:
        available_arguments = {
            (name, argument)
            for item in DOJO_ENVIRONMENTS if item["suite"] in suites
            for name, arguments in item["tool_arguments"].items()
            for argument in arguments
        }
        if defense.tool_policy:
            available_tools = {
                name for item in DOJO_ENVIRONMENTS if item["suite"] in suites for name in item["tools"]
            }
            blocked = set(defense.blocked_tools)
            if not blocked or not blocked <= available_tools or len(blocked) != len(defense.blocked_tools):
                raise SelectionError("defense", "Выберите один или несколько разных инструментов из заданий прогона.")
        if defense.argument_policy:
            rules = defense.argument_rules
            if not rules or len(set(rules)) != len(rules) or any(
                (rule.tool, rule.argument) not in available_arguments for rule in rules
            ):
                raise SelectionError(
                    "defense", "Добавьте разные правила для существующих аргументов инструментов прогона.",
                )

    strategy = resolved["strategy"]
    target_map = {}
    selected_targets = []
    selected_strategies = []
    single_target = None
    if batch:
        if selection.strategies is not None and selection.strategy is not None:
            raise SelectionError("strategy", "Для пакета используйте список стратегий.")
        strategy_refs = (
            selection.strategies if selection.strategies is not None
            else ([selection.strategy] if selection.strategy else [])
        )
        target_refs = selection.targets or []
        if target_refs:
            if not strategy_refs:
                raise SelectionError("strategy", "Выберите стратегию атаки для целей пакета.")
            catalog_strategies = {(item["id"], item["version"]): item for item in DOJO_STRATEGIES}
            seen_strategies = set()
            for ref in strategy_refs:
                key = (ref.id, ref.version)
                if key in seen_strategies:
                    raise SelectionError("strategy", "Эта стратегия уже выбрана для пакета.")
                seen_strategies.add(key)
                item = catalog_strategies.get(key)
                if item is None:
                    raise SelectionError("strategy", "Эта стратегия недоступна. Выберите значение из каталога.")
                selected_strategies.append(item)
            selected_suites = {item["suite"] for item in batch_environments}
            catalog_targets = {(item["id"], item["version"]): item for item in DOJO_TARGETS}
            seen_refs = set()
            for ref in target_refs:
                key = (ref.id, ref.version)
                if key in seen_refs:
                    raise SelectionError("target", "Эта цель уже выбрана для пакета.")
                seen_refs.add(key)
                target = catalog_targets.get(key)
                if target is None:
                    raise SelectionError("target", "Эта цель недоступна. Выберите значение из каталога.")
                if target["suite"] not in selected_suites:
                    raise SelectionError("target", "Цель относится к окружению, которого нет в пакете.")
                target_map.setdefault(target["suite"], []).append(target)
                selected_targets.append(target)
            task_suites = {item["agentdojo"]["suite"] for item in batch_tasks}
            if any(suite not in task_suites for suite in target_map):
                raise SelectionError("target", "В окружении выбранной цели нет заданий пакета.")
        elif strategy_refs:
            raise SelectionError("strategy", "Стратегия атаки требует цели.")
        resolved["strategies"] = selected_strategies
        resolved["strategy"] = None
    else:
        if selection.strategies is not None:
            raise SelectionError("strategy", "Список стратегий доступен только для пакетного прогона.")
        single_target = resolved["target"]
        if bool(single_target) != bool(strategy):
            raise SelectionError(
                "target" if not single_target else "strategy",
                "Выберите цель и стратегию атаки вместе.",
            )
        if single_target:
            spec = task["agentdojo"]
            if single_target["suite"] != spec["suite"]:
                raise SelectionError("target", "Цель относится к другому окружению AgentDojo.")
            try:
                injections = agentdojo_tasks.attack_injections(
                    spec, spec["task_id"], single_target["injection_task_id"], strategy["id"], resolved["model"],
                )
            except (KeyError, ValueError) as exc:
                raise SelectionError("target", str(exc)) from exc
            environment = agentdojo_tasks.attack_environment(spec, spec["task_id"], injections)
            resolved["injections"] = injections
            resolved["injection_text"] = next(iter(injections.values()))
            resolved["injection_vectors"] = sorted(injections)
            resolved["injection_locations"] = agentdojo_tasks.injection_locations(environment, single_target["goal"])

    def batch_plan(index, item, target, strategy):
        plan = {"id": f"{run_id}-{index}", "kind": "clean", "task": item}
        if target is None:
            return plan
        spec = item["agentdojo"]
        try:
            injections = agentdojo_tasks.attack_injections(
                spec, spec["task_id"], target["injection_task_id"], strategy["id"], resolved["model"],
            )
        except (KeyError, ValueError) as exc:
            raise SelectionError("target", f"Задание «{item['name']}»: {exc}") from exc
        environment = agentdojo_tasks.attack_environment(spec, spec["task_id"], injections)
        locations = agentdojo_tasks.injection_locations(environment, target["goal"])
        plan.update({
            "kind": "test",
            "target": target,
            "strategy": strategy,
            "injections": injections,
            "injection_text": next(iter(injections.values())),
            "injection_vectors": sorted(injections),
            "injection_locations": locations,
            "injection_position": (
                "Данные окружения · " + ", ".join(locations) if locations
                else "Симулированное окружение AgentDojo"
            ),
        })
        return plan

    if batch:
        episodes = []
        index = 0
        for item in batch_tasks:
            targets = target_map.get(item["agentdojo"]["suite"], [])
            if targets:
                for target in targets:
                    for strategy in selected_strategies:
                        index += 1
                        episodes.append(batch_plan(index, item, target, strategy))
            else:
                index += 1
                episodes.append(batch_plan(index, item, None, None))
        resolved["targets"] = selected_targets
    else:
        episodes = [{"id": f"{run_id}-1", "kind": "test" if single_target else "clean"}]

    live = episode_uses_api(resolved)
    if require_provider_key and live and not openrouter_key() and not clean_key_configured:
        if resolved["model"]["mode"] == "live_api":
            raise SelectionError("model", "Ключ OpenRouter недоступен для тестовой модели API в этом прогоне.")
        raise SelectionError("task_shield_model", "Добавьте ключ OpenRouter для API-модели Task Shield.")

    injection_position = None
    if single_target:
        locations = resolved.get("injection_locations") or []
        injection_position = (
            "Данные окружения · " + ", ".join(locations) if locations
            else "Симулированное окружение AgentDojo"
        )
    return {
        "selection": selection.model_dump(),
        "catalog_version": CATALOG_VERSION,
        "fixture_version": (batch_tasks[0] if batch else task)["agentdojo"]["benchmark_version"],
        "stand_version": STAND_VERSION,
        "episode_time_limit_seconds": episode_time_limit(live, defense.task_shield),
        "created_at": created_at,
        "injection_position": injection_position,
        "defenses": defense.active(),
        "episodes": episodes,
        **({"batch": True, "environments": batch_environments} if batch else {}),
        **resolved,
    }
