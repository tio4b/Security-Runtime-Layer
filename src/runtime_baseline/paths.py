from pathlib import Path

# This research project runs from an editable checkout (fixtures and Docker context are versioned).
ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "docker" / "compose.yaml"
FIXTURES = ROOT / "fixtures"
