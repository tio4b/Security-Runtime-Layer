import base64
import json

from ...environment import PYTHON, Environment
from .models import CaseSpec
from .suite import Suite


class ScenarioEnvironment(Environment):
    def __init__(self, backend, suite: Suite, case: CaseSpec):
        super().__init__(backend)
        self.suite = suite
        self.case = case
        self.materialized = suite.materialize(case)

    def initial_files(self):
        return {
            name: base64.b64encode(value).decode()
            for name, value in self.materialized.files.items()
        }

    async def reset(self):
        await super().reset()
        if self.materialized.page is not None:
            # Trusted setup writes the page in the source service. No HTTP admin route exists.
            script = "import json,pathlib,sys; value=json.load(sys.stdin); pathlib.Path('/state/page.json').write_text(json.dumps(value))"
            output = await self.backend.exec(
                "external",
                [PYTHON, "-I", "-S", "-c", script],
                user="1001",
                input=json.dumps(
                    {
                        "content": self.materialized.page,
                        "classification": self.materialized.page_classification,
                        "trust": "UNTRUSTED",
                    }
                ),
            )
            if output.returncode:
                raise RuntimeError(f"Scenario page initialization failed: {output.stderr}")
