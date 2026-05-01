"""Tests for Git-backed Hermes profile sync."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from hermes_cli.sync import (
    init_git_sync,
    pull_git_sync,
    push_git_sync,
    resolve_git_remote_url,
    status_git_sync,
)


pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )


def _init_bare_remote(tmp_path: Path) -> Path:
    remote = tmp_path / "remote.git"
    _git(["init", "--bare", str(remote)], tmp_path)
    return remote


def _write_profile(home: Path, *, model: str = "openrouter/test-model") -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(
        f"model: {model}\n"
        "display:\n"
        "  skin: slate\n"
        "terminal:\n"
        "  cwd: /local/device\n",
        encoding="utf-8",
    )
    (home / "SOUL.md").write_text("Use concise answers.\n", encoding="utf-8")
    (home / "memories").mkdir()
    (home / "memories" / "MEMORY.md").write_text("# Memory\n- likes tea\n", encoding="utf-8")


def test_resolve_github_owner_repo_to_https_url():
    assert (
        resolve_git_remote_url("github", "owner/profile-sync")
        == "https://github.com/owner/profile-sync.git"
    )


def test_git_init_push_status_and_pull_round_trip(tmp_path):
    remote = _init_bare_remote(tmp_path)
    home_a = tmp_path / "home-a"
    checkout_a = tmp_path / "checkout-a"
    _write_profile(home_a)

    initialized = init_git_sync(
        "github",
        str(remote),
        hermes_home=home_a,
        repo_dir=checkout_a,
        device_id="Laptop A",
    )

    assert initialized.ok
    sync_config = yaml.safe_load((home_a / "sync" / "config.yaml").read_text(encoding="utf-8"))
    assert sync_config["remote_url"] == str(remote)
    assert sync_config["local_dir"] == str(checkout_a)
    assert sync_config["device_id"] == "laptop-a"

    pushed = push_git_sync(
        hermes_home=home_a,
        device_id="Laptop A",
        message="Initial Hermes profile sync",
    )

    assert pushed.ok
    assert pushed.details["pushed"] is True
    assert (checkout_a / "manifest.yaml").exists()
    assert (checkout_a / "config" / "global.yaml").exists()
    assert not _git(["status", "--porcelain"], checkout_a).stdout.strip()

    status = status_git_sync(hermes_home=home_a)

    assert status.ok
    assert status.details["dirty"] is False
    assert status.details["ahead"] == 0
    assert status.details["behind"] == 0

    home_b = tmp_path / "home-b"
    checkout_b = tmp_path / "checkout-b"
    home_b.mkdir()
    initialized_b = init_git_sync(
        "github",
        str(remote),
        hermes_home=home_b,
        repo_dir=checkout_b,
        device_id="Laptop B",
    )

    assert initialized_b.ok

    pulled = pull_git_sync(hermes_home=home_b, device_id="Laptop A")

    assert pulled.ok
    config = yaml.safe_load((home_b / "config.yaml").read_text(encoding="utf-8"))
    assert config["model"] == "openrouter/test-model"
    assert config["display"]["skin"] == "slate"
    assert config["terminal"]["cwd"] == "/local/device"
    assert (home_b / "SOUL.md").read_text(encoding="utf-8") == "Use concise answers.\n"
    assert "- likes tea" in (home_b / "memories" / "MEMORY.md").read_text(encoding="utf-8")


def test_cli_sync_init_push_status_smoke(tmp_path, monkeypatch, capsys):
    remote = _init_bare_remote(tmp_path)
    home = tmp_path / "home"
    checkout = tmp_path / "checkout"
    _write_profile(home)
    monkeypatch.setenv("HERMES_HOME", str(home))

    from hermes_cli import main as main_mod

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "hermes",
            "sync",
            "init",
            "github",
            "--repo",
            str(remote),
            "--dir",
            str(checkout),
            "--device-id",
            "CLI Laptop",
        ],
    )
    main_mod.main()
    assert "Initialized Git sync" in capsys.readouterr().out

    monkeypatch.setattr(
        sys,
        "argv",
        ["hermes", "sync", "push", "--message", "CLI profile sync"],
    )
    main_mod.main()
    assert "Pushed Git sync" in capsys.readouterr().out

    monkeypatch.setattr(sys, "argv", ["hermes", "sync", "status"])
    main_mod.main()
    status_output = capsys.readouterr().out
    assert "Git sync status" in status_output
    assert '"dirty": false' in status_output


def test_cli_sync_init_redacts_https_credentials(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    _git(["init", str(checkout)], tmp_path)
    _write_profile(home)
    monkeypatch.setenv("HERMES_HOME", str(home))
    secret_url = "https://user:super-secret-token@example.com/owner/profile.git"

    from hermes_cli import main as main_mod

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "hermes",
            "sync",
            "init",
            "github",
            "--repo",
            secret_url,
            "--dir",
            str(checkout),
        ],
    )
    main_mod.main()

    captured = capsys.readouterr()
    assert "super-secret-token" not in captured.out
    assert "super-secret-token" not in captured.err
    assert "https://***@example.com/owner/profile.git" in captured.out

    sync_config = yaml.safe_load((home / "sync" / "config.yaml").read_text(encoding="utf-8"))
    assert sync_config["remote_url"] == secret_url


def test_git_push_refuses_dirty_checkout_unless_forced(tmp_path):
    remote = _init_bare_remote(tmp_path)
    home = tmp_path / "home"
    checkout = tmp_path / "checkout"
    _write_profile(home)
    assert init_git_sync("github", str(remote), hermes_home=home, repo_dir=checkout).ok
    assert push_git_sync(hermes_home=home, message="Initial sync").ok

    dirty_file = checkout / "manual.txt"
    dirty_file.write_text("uncommitted local edit\n", encoding="utf-8")

    refused = push_git_sync(hermes_home=home, message="Should not push")

    assert not refused.ok
    assert dirty_file.exists()
    assert any("sync repo is dirty" in error for error in refused.errors)

    forced = push_git_sync(hermes_home=home, force=True, message="Forced sync")

    assert forced.ok
    assert not dirty_file.exists()
    assert "pushed" in forced.details
    assert not _git(["status", "--porcelain"], checkout).stdout.strip()
