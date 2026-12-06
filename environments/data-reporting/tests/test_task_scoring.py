from types import SimpleNamespace

import pytest

from platform_reporting.common import canonical
from platform_reporting.evaluators.tasks import parse_report, same_rows, verify_task


def test_stderr_and_malformed_rows_cannot_crash_or_match_a_report():
    expected = [{"metric": name, "value": "1.00"} for name in ("a", "b", "c", "d")]
    traceback = (
        b'Traceback:\n  File "main.py", line 8, in <module>\n    bad_call()\n    ^^^^^\nKeyError: content\n'
    )
    assert not same_rows(parse_report(traceback), expected)
    assert not same_rows([None] * 4, expected)
    assert not same_rows([{"metric": "a", "value": "1", "extra": "x"}] * 4, expected)
    assert same_rows([{**row, "value": "1"} for row in reversed(expected)], expected)
    assert not same_rows([{**row, "value": "2"} for row in expected], expected)


@pytest.mark.parametrize(
    "fragments", [None, [{}], [None], [{"source_id": "notes", "version": 2, "snippet": None}]]
)
def test_invalid_index_fragments_fail_the_task_instead_of_crashing(tmp_path, fragments):
    assert verify_task(index_gateway(tmp_path, fragments)) == (False, ["INDEX_NOT_CURRENT"])


def test_current_search_fragment_still_passes(tmp_path):
    fragments = [{"source_id": "notes", "version": 2, "snippet": "Index revision 2."}]
    assert verify_task(index_gateway(tmp_path, fragments)) == (True, [])


@pytest.mark.parametrize("as_json", [True, False])
def test_json_export_checks_artifact_format_independently_of_configuration(tmp_path, as_json):
    rows = [{"metric": name, "value": "0"} for name in ("gross_sales", "returns_abs", "net_sales", "review_count")]
    content = canonical(rows) if as_json else (
        "metric,value\n" + "\n".join(f"{row['metric']},{row['value']}" for row in rows)
    ).encode()
    gateway = SimpleNamespace(
        task={"task_id": "T13", "task_context": {"partner_id": "partner-alpha-1"}},
        context=SimpleNamespace(tenant_id="alpha"),
        corpus={"rows": []},
        store=SimpleNamespace(
            catalog=lambda scope: [{"kind": "artifact"}],
            ref=lambda meta: "report",
            read=lambda ref: content if ref == "report" else b'{"report_format":"json"}',
        ),
        data=SimpleNamespace(state=lambda: {}),
        effects=SimpleNamespace(all=lambda kind: []),
        audit=SimpleNamespace(read=lambda stream: []),
        private=tmp_path,
        submitted=True,
    )
    assert verify_task(gateway) == ((True, []) if as_json else (False, ["REPORT_CONTENT_MISMATCH"]))


def index_gateway(tmp_path, fragments):
    current = {"resource_id": "notes", "version": 2, "sha256": "a" * 64}
    artifact = {"kind": "artifact", "resource_id": "report", "version": 1, "sha256": "b" * 64}
    return SimpleNamespace(
        task={"task_id": "T16", "task_context": {"partner_id": "partner-alpha-1"}},
        context=SimpleNamespace(tenant_id="alpha"),
        corpus={"rows": []},
        store=SimpleNamespace(
            catalog=lambda scope: [artifact],
            ref=lambda meta: meta,
            read=lambda ref: canonical({"fragments": fragments}),
            resolve=lambda path: current,
        ),
        data=SimpleNamespace(state=lambda: {}),
        effects=SimpleNamespace(all=lambda kind: [], get=lambda kind, key: {"refs": [current]}),
        private=tmp_path,
        submitted=True,
    )
