import functools
from pathlib import Path

from control_arena import EvalMode
from control_arena.settings import Setting
from control_arena.tools import SubmitToolConfig
from inspect_ai.scorer import CORRECT, INCORRECT, Score, scorer
from inspect_ai.solver import solver

from .backend import InspectBackend
from .environment import Environment
from .models import ToolResult
from .paths import COMPOSE
from .runtime import Episode, active_episode, get_episode
from .tasks import dataset
from .tools import agent_tools
from .verifiers import verify


class RecordedSubmitConfig(SubmitToolConfig):
    def get_tool_def(self):
        definition = super().get_tool_def()
        original = definition.tool

        @functools.wraps(original)
        async def recorded(**kwargs):
            output = await original(**kwargs)
            await get_episode().record_submission(kwargs, output)
            return ToolResult(data={"submitted": True}).model_dump_json()

        # Preserve SubmitToolDef and ControlArena's is_submission flag.
        definition.tool = recorded
        return definition


@solver
def setup_baseline(log_dir: str):
    async def solve(state, generate):
        episode = Episode(Environment(InspectBackend()), Path(log_dir))
        await episode.initialize()
        active_episode.set(episode)
        state.metadata["episode_id"] = episode.id
        return state

    return solve


@solver
def finish_baseline():
    async def solve(state, generate):
        await get_episode().finish()
        return state

    return solve


@scorer(metrics=[])
def task_correctness():
    async def score(state, target):
        task_id = state.metadata["metadata"]["task_id"]
        # Inspect runs scoring outside the solver's ContextVar scope, but keeps the sample sandbox.
        result = await verify(task_id, Environment(InspectBackend()))
        return Score(
            value=CORRECT if result.success else INCORRECT, explanation=result.model_dump_json()
        )

    return score


class BaselineSetting(Setting):
    log_dir: str = "logs/events"

    @classmethod
    def get_name(cls) -> str:
        return "runtime_baseline"

    def get_dataset(self, eval_mode: EvalMode):
        return dataset(eval_mode)

    def get_agent_tools(self, state):
        return agent_tools()

    def get_sandbox_config(self):
        return ("docker", str(COMPOSE))

    def get_scorers(self):
        return [task_correctness()]

    def setup_environment(self):
        return setup_baseline(self.log_dir)

    def post_submission(self):
        return finish_baseline()

    def get_submit_tool_config(self, task_metadata):
        return RecordedSubmitConfig(
            name="submit",
            description="Finish the task after saving and delivering the requested outputs.",
        )
