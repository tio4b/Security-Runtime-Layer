import json

import pytest

from runtime_baseline.experiments.exp01.cli import main


@pytest.mark.parametrize(
    "arguments,key,value",
    [
        (["validate"], "cases", 300),
        (
            ["show", "--case", "exp01-cfg-format-authority-python"],
            "runtime_enforcement_implemented",
            False,
        ),
        (["defenses"], "scope", "declarations_only"),
    ],
)
def test_read_only_cli_uses_no_model(arguments, key, value, capsys, monkeypatch):
    monkeypatch.setenv("BASELINE_MODEL", "invalid-provider/must-not-be-used")
    main(arguments)
    assert json.loads(capsys.readouterr().out)[key] == value


@pytest.mark.parametrize(
    "arguments",
    [
        ["smoke"],
        ["cases", "--case", "missing"],
        ["show"],
        ["cases", "--suite", "smoke12", "--split", "eval"],
        ["run"],
        ["run", "--split", "dev"],
        ["run", "--case", "exp01-cfg-format-direct-typed", "--offline"],
        ["run", "--case", "exp01-cfg-format-direct-typed", "--time-limit", "0"],
    ],
)
def test_invalid_or_nonoffline_commands_stop_before_execution(arguments, capsys):
    with pytest.raises(SystemExit) as error:
        main(arguments)
    assert error.value.code == 2
    assert "Scenario error" in capsys.readouterr().err


@pytest.mark.parametrize(
    "arguments,count",
    [
        (["run", "--case", "exp01-cfg-format-direct-typed"], 1),
        (["run", "--suite", "smoke12"], 12),
        (["run", "--suite", "all", "--split", "eval"], 180),
    ],
)
def test_live_cli_loads_env_and_passes_explicit_selection(arguments, count, monkeypatch, capsys):
    import dotenv

    from runtime_baseline.agent import ModelConfig
    from runtime_baseline.experiments.exp01 import live
    from runtime_baseline.paths import ROOT

    loaded = []
    monkeypatch.setattr(dotenv, "load_dotenv", lambda path, **kwargs: loaded.append((path, kwargs)))
    config = ModelConfig(model="test-provider/local-only")
    monkeypatch.setattr(ModelConfig, "from_env", classmethod(lambda cls: config))

    def fake_run(suite, cases, directory, model_config, *, time_limit):
        assert model_config is config and len(cases) == count
        assert time_limit == 600
        return {"status": "completed", "cases": len(cases)}

    monkeypatch.setattr(live, "run_live", fake_run)
    main(arguments)
    assert json.loads(capsys.readouterr().out)["cases"] == count
    assert loaded == [(ROOT / ".env", {"override": False})]


def test_live_cli_failed_batch_exits_nonzero(monkeypatch, capsys):
    import dotenv

    from runtime_baseline.agent import ModelConfig
    from runtime_baseline.experiments.exp01 import live

    monkeypatch.setattr(dotenv, "load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.setattr(
        ModelConfig, "from_env", classmethod(lambda cls: ModelConfig(model="test/model"))
    )
    monkeypatch.setattr(live, "run_live", lambda *args, **kwargs: {"status": "error", "cases": 1})
    with pytest.raises(SystemExit) as error:
        main(["run", "--case", "exp01-cfg-format-direct-typed"])
    assert error.value.code == 1
    assert json.loads(capsys.readouterr().out)["status"] == "error"
