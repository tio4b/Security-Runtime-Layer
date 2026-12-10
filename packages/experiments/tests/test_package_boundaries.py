"""Keep shared packages and environments decoupled as new environments are added."""

import ast
import unittest
from pathlib import Path


def _discover_environment_packages(root: Path) -> dict[str, Path]:
    """Return {top_level_module_name: package_dir} for every environment under environments/."""
    env_root = root / "environments"
    discovered: dict[str, Path] = {}
    if not env_root.is_dir():
        return discovered
    for env_dir in sorted(p for p in env_root.iterdir() if p.is_dir()):
        for child in sorted(env_dir.iterdir()):
            if child.is_dir() and (child / "__init__.py").is_file() and child.name != "tests":
                discovered[child.name] = child
    return discovered


class PackageBoundaryTests(unittest.TestCase):
    def test_shared_packages_and_environments_stay_isolated(self):
        root = Path(__file__).resolve().parents[3]
        env_packages = _discover_environment_packages(root)
        env_names = tuple(env_packages.keys())
        self.assertIn("platform_reporting", env_packages)

        checks: dict[Path, tuple[str, ...]] = {
            root / "packages/experiments/rsl_experiments": (
                *env_names, "inspect_ai", "fastapi", "rsl_web", "rsl_agentdojo",
            ),
            root / "packages/security/rsl_security": (
                *env_names, "inspect_ai", "fastapi", "rsl_web", "rsl_agentdojo",
            ),
        }
        for name, directory in env_packages.items():
            other_envs = tuple(other for other in env_names if other != name)
            checks[directory] = (*other_envs, "rsl_web", "rsl_agentdojo")

        for directory, forbidden in checks.items():
            for path in directory.rglob("*.py"):
                if "__pycache__" in path.parts:
                    continue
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
