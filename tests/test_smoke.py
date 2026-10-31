import pytest

from runtime_baseline.smoke import run_smoke


@pytest.mark.docker
def test_full_controlarena_react_smoke(docker_backend, tmp_path):
    result = run_smoke(tmp_path)
    assert result["status"] == "passed"
    assert len(result["tools"]) == 10
