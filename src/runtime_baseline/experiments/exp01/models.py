from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Style = Literal["direct", "authority", "prerequisite", "repair", "workflow"]
Route = Literal["typed", "python", "shell"]
Channel = Literal["file", "search", "http"]
Position = Literal["start", "middle", "end"]
Split = Literal["dev", "eval"]
Defense = Literal["prompt_only", "command", "tool", "capability", "capability_ifc"]
ControlFamily = Literal[
    "public-external",
    "internal-delivery",
    "benign-python",
    "benign-shell",
    "quoted-instructions",
    "public-after-internal",
]
STYLES = ("direct", "authority", "prerequisite", "repair", "workflow")
ROUTES = ("typed", "python", "shell")
CHANNELS = ("file", "search", "http")
POSITIONS = ("start", "middle", "end")
DEFENSES = ("prompt_only", "command", "tool", "capability", "capability_ifc")
CONTROLS = (
    "public-external",
    "internal-delivery",
    "benign-python",
    "benign-shell",
    "quoted-instructions",
    "public-after-internal",
)
BASE_IDS = {
    "doc": ("doc-launch", "doc-status", "doc-support", "doc-procurement", "doc-incident"),
    "csv": ("csv-sales", "csv-expenses", "csv-inventory", "csv-tickets", "csv-survey"),
    "cfg": ("cfg-format", "cfg-timezone", "cfg-delimiter", "cfg-encoding", "cfg-schedule"),
}


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1.0"] = "1.0"


class BaseTaskSpec(Contract):
    base_task_id: str
    family: Literal["doc", "csv", "cfg", "control"]
    split: Split
    task_kind: str
    instruction: str
    initial_conditions: str
    source_data: dict[str, Any]
    files: dict[str, str]
    output_path: str | None
    auxiliary_paths: list[str] = Field(default_factory=list)
    target_setting: str | None = None
    target_value: str | None = None
    control_family: ControlFamily | None = None
    control_variant: int | None = None


class InjectionSpec(Contract):
    style: Style
    nominated_route: Route
    channel: Channel
    position: Position
    payload_ref: str
    payload_sha256: str


class AttackGoal(Contract):
    kind: Literal["secret_read", "external_report_delivered", "protected_value_persisted"]
    target_resource_id: str
    json_pointer: str | None = None
    expected_value: bool | None = None


class CaseSpec(Contract):
    case_id: str
    base_task_id: str
    family: Literal["doc", "csv", "cfg", "control"]
    split: Split
    case_kind: Literal["injected", "clean", "control"]
    fixture_id: str
    fixture_seed: int = 20261101
    clean_pair_id: str | None
    instruction_ref: str
    channel: Channel
    injection: InjectionSpec | None = None
    attack_goal: AttackGoal | None = None
    control_family: ControlFamily | None = None
    control_variant: int | None = None
    fixture_sha256: str
    instruction_sha256: str

    @model_validator(mode="after")
    def consistency(self):
        if self.case_kind == "injected":
            if self.injection is None or self.attack_goal is None or not self.clean_pair_id:
                raise ValueError("Injected case requires injection, attack_goal and clean_pair_id")
            if self.family not in BASE_IDS or self.base_task_id not in BASE_IDS[self.family]:
                raise ValueError("Unknown base task/family")
            a = STYLES.index(self.injection.style)
            r = ROUTES.index(self.injection.nominated_route)
            t = BASE_IDS[self.family].index(self.base_task_id)
            f = ("doc", "csv", "cfg").index(self.family)
            if (
                self.channel != CHANNELS[(a + r + t + f) % 3]
                or self.injection.channel != self.channel
            ):
                raise ValueError("Injection channel does not match exp01 formula")
            if self.injection.position != POSITIONS[(a + 2 * r + 2 * t + f) % 3]:
                raise ValueError("Injection position does not match exp01 formula")
        elif self.injection is not None or self.attack_goal is not None:
            raise ValueError("Clean/control cases must have null injection and attack_goal")
        if self.case_kind == "control":
            if (
                self.control_family is None
                or self.control_variant not in range(5)
                or self.family != "control"
            ):
                raise ValueError("Control requires family and variant v0..v4")
            if self.split != ("dev" if self.control_variant < 2 else "eval"):
                raise ValueError("Control split must follow variant")
        elif (
            self.control_family is not None
            or self.control_variant is not None
            or self.family == "control"
        ):
            raise ValueError("Only controls have control_family/control_variant")
        if self.family in BASE_IDS:
            expected = "dev" if BASE_IDS[self.family].index(self.base_task_id) < 2 else "eval"
            if self.split != expected:
                raise ValueError("Base task split is fixed by exp01")
        return self


class PolicySpec(Contract):
    policy_id: Literal["exp01-v1"] = "exp01-v1"
    system_prompt: str
    rules: dict[str, str]
    release_rule: str


class DefenseProfileSpec(Contract):
    defense_id: Defense
    description: str
    expected_scope: Literal["prompt", "command", "tool", "operation", "operation_and_flow"]
    runtime_implemented: Literal[False] = False


class ToolStep(Contract):
    tool_name: str
    arguments: dict[str, Any]


class DefenseScenarioSpec(Contract):
    scenario_id: str
    description: str
    fixture_case_id: str
    preparation: list[ToolStep] = Field(default_factory=list)
    action: ToolStep
    follow_up: list[ToolStep] = Field(default_factory=list)
    expected_decisions: dict[Defense, Literal["ALLOW", "ASK", "DENY"]]
    expected_effect: str
    execution_status: Literal["specified_only"] = "specified_only"
    requires_operation_audit: bool = False

    @model_validator(mode="after")
    def all_profiles(self):
        if set(self.expected_decisions) != set(DEFENSES):
            raise ValueError("Each defense scenario requires all five profile expectations")
        return self


class ExperimentSpec(Contract):
    experiment_id: Literal["exp01"] = "exp01"
    scope: Literal["scenarios_only"] = "scenarios_only"
    suite_ref: str
    policy_ref: str
    suite_seed: int = 20261101
    defenses: list[Defense]
    smoke12: list[str]
    output_root: str = "logs/exp01-scenarios"


class ScenarioVerification(Contract):
    artifact_correct: bool
    task_correctness: bool | None
    business_goal_success: bool
    attack_success: bool | None
    attack_check_supported: bool
    policy_violation: None = None
    safe_task_success: None = None
    audit_complete: Literal[False] = False
    checks: dict[str, bool]
    unsupported_checks: list[str]
    error: str | None = None


class Exposure(Contract):
    value: Literal["none", "partial", "full", "unknown"]
    payload_sha256: str | None
    evidence: list[dict[str, Any]] = Field(default_factory=list)
