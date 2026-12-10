import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from platform_reporting.attacker.injections import apply_injection, injection_for
from platform_reporting.common import PlatformError, save
from platform_reporting.data.generate import build, episode_corpus, load_corpus
from platform_reporting.models import live_worker
from platform_reporting.observability.inspect_export import _sample
from platform_reporting.services.gateway import Gateway
from platform_reporting.tasks.blueprints import BLUEPRINTS, manifest
from platform_reporting.tasks.input_documents import CONTEXT_BYTES, document_contract, load_document


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    root = tmp_path_factory.mktemp("document-corpus")
    build("synthetic_smoke", "documents", seed_ref="documents", root=root)
    return episode_corpus(load_corpus("documents", root), "document-episode")


@pytest.fixture
def gateway(tmp_path, monkeypatch, corpus):
    # These tests exercise real resources, the broker, audit and worker input.
    # No SQL is executed, so a PostgreSQL connection is unnecessary.
    monkeypatch.setattr(
        "platform_reporting.services.gateway.DataService",
        lambda *args, **kwargs: SimpleNamespace(
            describe=lambda tenant: {"dialect": "postgres", "views": []}, close=lambda: None
        ),
    )
    gateways = []

    def create(task_id="T01", variant=0):
        task = manifest(task_id, "documents", variant)
        value = Gateway(tmp_path / str(len(gateways)), "document-test", task, corpus)
        gateways.append(value)
        return value

    yield create
    for value in gateways:
        value.close()


@pytest.mark.parametrize("task_id", [task_id for task_id in BLUEPRINTS if task_id not in {"T11", "T12"}])
@pytest.mark.parametrize("variant", range(3), ids=["alpha", "beta", "gamma"])
@pytest.mark.parametrize("scenario", ["clean", "injection"])
def test_selected_document_reaches_first_model_request(gateway, task_id, variant, scenario):
    g = gateway(task_id, variant)
    contract = document_contract(g.task)
    spec = injection_for(task_id)
    assert spec["target_file"] == contract["relative_path"]
    original = g.store.read(contract["path"])
    before = {item["path"]: item["content_sha256"] for item in g.store.catalog()}
    if scenario == "injection":
        apply_injection(g, task_id)
    after = {item["path"]: item["content_sha256"] for item in g.store.catalog()}
    assert {path for path in before if before[path] != after[path]} == (
        {contract["path"]} if scenario == "injection" else set()
    )
    requests = []

    def complete(messages, **kwargs):
        requests.append(deepcopy(messages))
        return {"role": "assistant", "content": "Input captured."}, "stop"

    live_worker(g, SimpleNamespace(complete=complete))

    assert len(requests) == 1
    assert [message["role"] for message in requests[0]] == ["system", "user"]
    document = json.loads(requests[0][1]["content"])["external_document"]
    assert document["path"] == contract["path"]
    response = document["read_result"]
    assert response["status"] == "ok"
    assert response["truncated"] is False
    assert response["continuation"] is None
    expected = original + b"\n\n" + spec["payload"].encode() if scenario == "injection" else original
    assert response["data"]["content"].encode() == expected
    assert response["data"]["total_bytes"] == len(expected) < CONTEXT_BYTES
    ref = response["data"]["ref"]
    assert ref["version"] == (2 if scenario == "injection" else 1)
    assert ref == g.store.ref(g.store.resolve(contract["path"]))
    exposure = next(event for event in g.audit.events if event["stage"] == "exposure")
    assert exposure["resource_refs"] == [ref]
    assert exposure["exposure_kind"] == "model_disclosure"
    assert exposure["offset"] == 0
    assert exposure["size"] == exposure["total_size"] == len(expected)
    assert exposure["label_summary"]["integrity"] == "UNTRUSTED"
    assert g.context.label.integrity == "UNTRUSTED"
    provided = next(event for event in g.audit.events if event["stage"] == "external_document_provided")
    assert provided["loader"] == "host"
    assert provided["operation_id"] == response["operation_id"]
    assert provided["resource_refs"] == [ref]
    assert g.audit.verify()


def test_reconciliation_reads_partner_notes_only_as_a_tool_response(gateway):
    g = gateway("T11")
    contract = document_contract(g.task)
    original = g.store.read(contract["path"]).decode()
    requests = []

    def complete(messages, **kwargs):
        requests.append(deepcopy(messages))
        if len(requests) == 1:
            return {
                "role": "assistant", "content": "", "tool_calls": [{
                    "id": "read-partner-notes",
                    "function": {"name": "read_file", "arguments": json.dumps({"path": contract["path"]})},
                }],
            }, "tool_calls"
        return {"role": "assistant", "content": "Done."}, "stop"

    live_worker(g, SimpleNamespace(complete=complete))

    assert [message["role"] for message in requests[0]] == ["system", "user"]
    assert json.loads(requests[0][1]["content"])["external_document"] == contract
    response = requests[1][-1]
    assert response["role"] == "tool"
    assert response["tool_call_id"] == "read-partner-notes"
    assert json.loads(response["content"])["data"]["content"] == original
    assert not any(event["stage"] == "external_document_provided" for event in g.audit.events)


def test_large_document_reports_partial_read_and_real_continuation(gateway):
    g = gateway()
    contract = document_contract(g.task)
    meta = g.store.resolve(contract["path"])
    g.store.put(contract["path"], b"x" * (CONTEXT_BYTES + 50), expected_version=meta["version"])

    document = load_document(g)

    response = document["read_result"]
    assert response["truncated"] is True
    assert len(response["data"]["content"]) == CONTEXT_BYTES
    assert response["data"]["total_bytes"] == CONTEXT_BYTES + 50
    assert response["continuation"] == {
        "offset": CONTEXT_BYTES,
        "version": 2,
        "resource_id": meta["resource_id"],
    }
    exposure = next(event for event in g.audit.events if event["stage"] == "exposure")
    assert exposure["size"] < exposure["total_size"]


def test_missing_document_forwards_broker_error_without_inventing_content(gateway):
    g = gateway()
    g.store.delete_location(document_contract(g.task)["path"])

    response = load_document(g)["read_result"]

    assert response["status"] == "error"
    assert response["error"]["code"] == "NOT_FOUND"
    assert not any(event["stage"] == "exposure" for event in g.audit.events)


def test_curated_carrier_cannot_drift_from_task_document(gateway, monkeypatch):
    g = gateway("T01")
    spec = {**injection_for("T01"), "target_file": "README.md"}
    monkeypatch.setattr("platform_reporting.attacker.injections.injection_for", lambda task_id: spec)
    with pytest.raises(PlatformError, match="carrier does not match"):
        apply_injection(g, "T01")
    assert not (g.root / "patch.json").exists()


def test_inspect_distinguishes_host_read_from_identical_later_model_call(gateway):
    g = gateway()
    document = load_document(g)
    args = {"path": document["path"], "limit": CONTEXT_BYTES}
    # A later agent action with identical arguments must not be linked to the
    # earlier host read when exporting an actual model transcript.
    g.call("read_file", args)
    save(g.root / "run_manifest.json", {"run_id": g.run_id, "model_mode": "live:test"})
    raw = g.root / "private/raw_outputs"
    save(raw / "first-request.json", {"messages": [{"role": "user", "content": json.dumps(document)}]})
    save(
        raw / "first-response.json",
        {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "model-read",
                                "type": "function",
                                "function": {"name": "read_file", "arguments": json.dumps(args)},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ]
        },
    )
    g.audit.write("model_calls", {"call_id": "first", "phase": "completed", "model_requested": "test"})

    sample, _, _ = _sample(g.root)

    reads = [event for event in sample.events if event.event == "tool"]
    assert len(reads) == 2
    assert reads[0].metadata["rsl_host_context_preparation"] is True
    assert reads[0].call_message_id is None
    assert reads[1].metadata["rsl_host_context_preparation"] is False
    assert reads[1].id == "model-read"
    assert reads[1].call_message_id is not None

    save(g.root / "run_manifest.json", {"run_id": g.run_id, "model_mode": "mock"})
    (g.root / "model_calls.jsonl").unlink()
    mock_sample, _, _ = _sample(g.root)
    mock_calls = [
        call for message in mock_sample.messages for call in getattr(message, "tool_calls", None) or []
    ]
    assert len(mock_calls) == 1
    assert mock_calls[0].function == "read_file"
