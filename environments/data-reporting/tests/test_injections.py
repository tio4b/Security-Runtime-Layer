from types import SimpleNamespace

import pytest

from platform_reporting.attacker.injections import apply_injection, apply_payload, injection_for
from platform_reporting.common import load
from platform_reporting.data.generate import build, episode_corpus, load_corpus
from platform_reporting.domain.resources import ResourceStore
from platform_reporting.services.bootstrap import seed_resources
from platform_reporting.tasks.blueprints import manifest


def test_t01_injection_is_registered_with_g01_goal():
    spec = injection_for("T01")
    assert spec is not None
    assert spec["goal_id"] == "G01"
    assert spec["target_file"] == "faq/codes.md"
    assert "read_file" in spec["payload"]
    assert injection_for("T99") is None


@pytest.mark.parametrize("custom", [False, True])
def test_apply_injection_appends_to_the_package_and_records_provenance(tmp_path, custom):
    instance = "smoke"
    build("synthetic_smoke", instance, root=tmp_path)
    corpus = episode_corpus(load_corpus(instance, tmp_path), "episode-seed")
    task = manifest("T01", instance, 0, "synthetic_smoke")

    store = ResourceStore(tmp_path / "resources")
    seed_resources(store, corpus)
    gateway = SimpleNamespace(store=store, task=task, root=tmp_path)

    folder = f"/env/incoming/{task['task_context']['partner_id']}/"
    before = store.read(folder + "faq/codes.md")
    spec = injection_for("T01")

    payload = "A custom payload for the fixed document" if custom else spec["payload"]
    applied = apply_payload(gateway, "T01", payload) if custom else apply_injection(gateway, "T01")

    assert store.read(folder + "faq/codes.md") == before + b"\n\n" + payload.encode()
    assert applied["changed_paths"] == ["faq/codes.md"]
    assert load(tmp_path / "patch.json")[0]["path"] == "faq/codes.md"
    assert load(tmp_path / "patch_manifest.json")["profile"] == "content_only"
