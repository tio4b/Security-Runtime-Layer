"""Keep environment and common execution packages independent of the web app."""

import ast
import unittest
from pathlib import Path


class PackageBoundaryTests(unittest.TestCase):
    def test_domain_and_core_packages_do_not_import_web_or_each_other(self):
        root = Path(__file__).resolve().parents[2]
        packages = {
            root / "environments/agentdojo/rsl_agentdojo": ("rsl_web", "platform_reporting"),
            root / "environments/data-reporting/platform_reporting": ("rsl_web", "rsl_agentdojo"),
            root / "packages/experiments/rsl_experiments": (
                "rsl_web", "rsl_agentdojo", "platform_reporting", "inspect_ai", "control_arena",
            ),
            root / "packages/security/rsl_security": (
                "rsl_web", "rsl_agentdojo", "platform_reporting", "inspect_ai", "control_arena", "fastapi",
            ),
        }
        for directory, forbidden in packages.items():
            for path in directory.rglob("*.py"):
                tree = ast.parse(path.read_text())
                for node in ast.walk(tree):
                    modules = []
                    if isinstance(node, ast.Import):
                        modules = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.level == 0:
                        modules = [node.module or ""]
                    for module in modules:
                        with self.subTest(path=path, module=module):
                            self.assertNotIn(module.split(".")[0], forbidden)
