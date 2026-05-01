"""Tests for profile sync merge quality."""

import json
from pathlib import Path

import yaml

from hermes_cli.sync import export_profile_sync, import_profile_sync


def _write_sync_manifest(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "manifest.yaml").write_text(
        "format: hermes-profile-sync\n"
        "version: 1\n"
        "created_at: '2026-04-29T00:00:00+00:00'\n"
        "source_device: test-device\n",
        encoding="utf-8",
    )


def _memory_entry(
    target: str,
    content: str,
    *,
    deleted: bool = False,
    updated_at: str = "",
) -> dict:
    import hashlib

    digest = hashlib.sha256(f"{target}\0{content}".encode("utf-8")).hexdigest()[:24]
    return {
        "id": f"mem_{digest}",
        "target": target,
        "content": content,
        "source_device": "remote",
        "created_at": "1970-01-01T00:00:00Z",
        "updated_at": updated_at,
        "deleted": deleted,
    }


def test_import_merges_config_by_key_and_writes_conflict_file(tmp_path):
    home = tmp_path / "home"
    repo = tmp_path / "sync-repo"
    home.mkdir()
    _write_sync_manifest(repo)
    (repo / "config" / "devices").mkdir(parents=True)
    (home / "config.yaml").write_text(
        "display:\n"
        "  skin: local\n"
        "  response_box: false\n"
        "agent:\n"
        "  max_iterations: 12\n"
        "terminal:\n"
        "  cwd: /local/device\n",
        encoding="utf-8",
    )
    (repo / "config" / "global.yaml").write_text(
        "display:\n"
        "  skin: remote\n"
        "  prompt_symbol: '>'\n"
        "agent:\n"
        "  quiet_mode: true\n",
        encoding="utf-8",
    )
    (repo / "config" / "devices" / "laptop.yaml").write_text(
        "terminal:\n"
        "  cwd: /remote/device\n"
        "  background_timeout: 30\n",
        encoding="utf-8",
    )

    result = import_profile_sync(repo, hermes_home=home, device_id="laptop", dry_run=False)

    assert result.ok
    config = yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))
    assert config["display"]["skin"] == "local"
    assert config["display"]["prompt_symbol"] == ">"
    assert config["display"]["response_box"] is False
    assert config["agent"]["max_iterations"] == 12
    assert config["agent"]["quiet_mode"] is True
    assert config["terminal"]["cwd"] == "/local/device"
    assert config["terminal"]["background_timeout"] == 30

    conflicts = list(home.glob("config.yaml.sync-conflict-*"))
    assert len(conflicts) == 1
    conflict_config = yaml.safe_load(conflicts[0].read_text(encoding="utf-8"))
    assert conflict_config == {
        "display": {"skin": "remote"},
        "terminal": {"cwd": "/remote/device"},
    }
    assert any("Config conflicts at config.display.skin" in warning for warning in result.warnings)
    assert any(op["action"] == "write_conflict" for op in result.plan)


def test_memory_jsonl_merge_preserves_remote_tombstones_by_id(tmp_path):
    home = tmp_path / "home"
    repo = tmp_path / "sync-repo"
    (home / "memories").mkdir(parents=True)
    _write_sync_manifest(repo)
    (repo / "memory").mkdir()
    deleted_entry = _memory_entry(
        "memory",
        "- stale memory",
        deleted=True,
        updated_at="2026-05-01T00:00:00Z",
    )
    remote_entry = _memory_entry("memory", "- remote memory")
    (repo / "memory" / "entries.jsonl").write_text(
        json.dumps(deleted_entry, sort_keys=True) + "\n"
        + json.dumps(remote_entry, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (home / "memories" / "MEMORY.md").write_text(
        "# Memory\n- stale memory\n- local memory\n",
        encoding="utf-8",
    )

    imported = import_profile_sync(repo, hermes_home=home, device_id="laptop", dry_run=False)

    assert imported.ok
    memory_text = (home / "memories" / "MEMORY.md").read_text(encoding="utf-8")
    assert "- stale memory" not in memory_text
    assert "- local memory" in memory_text
    assert "- remote memory" in memory_text

    exported = export_profile_sync(repo, hermes_home=home, device_id="laptop")

    assert exported.ok
    entries = [
        json.loads(line)
        for line in (repo / "memory" / "entries.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    stale_entries = [entry for entry in entries if entry["content"] == "- stale memory"]
    assert stale_entries == [deleted_entry]
