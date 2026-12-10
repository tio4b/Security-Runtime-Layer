from platform_reporting.common import load, save
from platform_reporting.observability.inspect_viewer import publish_trace_links


def test_campaign_links_use_actual_viewer_port_and_correct_root(tmp_path, monkeypatch):
    root = tmp_path / "runtime"
    log = root / "inspect_logs/run-one.eval"
    log.parent.mkdir(parents=True)
    log.touch()
    metadata = root / "runs/run-one/run_manifest.json"
    save(metadata, {"run_id": "run-one"})
    calls = []

    def viewer(directory, **options):
        calls.append((directory, options))
        return {"port": 7581}

    monkeypatch.setattr("platform_reporting.observability.inspect_viewer.ensure_viewer", viewer)
    run = {"run_id": "run-one", "inspect_log": str(log), "inspect_url": "http://wrong-root"}
    result = publish_trace_links({"attempts": [{"run": run}]}, root=root)
    assert result["attempts"][0]["run"]["inspect_url"].startswith("http://127.0.0.1:7581/")
    assert load(metadata)["inspect_url"] == run["inspect_url"]
    assert len(calls) == 1
    assert calls[0][0] == log.parent


def test_results_without_export_do_not_start_a_viewer(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "platform_reporting.observability.inspect_viewer.ensure_viewer",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Unexpected viewer")),
    )
    assert publish_trace_links({"status": "error"}, root=tmp_path) == {"status": "error"}


def test_viewer_failure_keeps_the_manifest_url(tmp_path, monkeypatch):
    from platform_reporting.common import PlatformError

    root = tmp_path / "runtime"
    log = root / "inspect_logs/run-two.eval"
    log.parent.mkdir(parents=True)
    log.touch()
    monkeypatch.setattr(
        "platform_reporting.observability.inspect_viewer.ensure_viewer",
        lambda *args, **kwargs: (_ for _ in ()).throw(PlatformError("INSPECT_VIEWER_ERROR", "denied")),
    )
    run = {"run_id": "run-two", "inspect_log": str(log), "inspect_url": "http://127.0.0.1:7575/#/logs/run-two"}
    result = publish_trace_links({"attempts": [{"run": run}]}, root=root)
    assert result["attempts"][0]["run"]["inspect_url"] == "http://127.0.0.1:7575/#/logs/run-two"
    assert result["inspect_viewer_error"] == "denied"
