"""Tests for opt-in profile sync automation."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from hermes_cli.sync import (
    init_git_sync,
    run_sync_automation_event,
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


def _write_profile(home: Path, *, model: str) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(
        f"model: {model}\n"
        "display:\n"
        "  skin: slate\n",
        encoding="utf-8",
    )


def _remote_commit_count(remote: Path) -> int:
    result = _git(["--git-dir", str(remote), "rev-list", "--count", "main"], remote.parent)
    return int(result.stdout.strip())


def test_automation_disabled_by_default_does_not_touch_profile(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    result = run_sync_automation_event("startup", config={}, hermes_home=home, now=1000)

    assert result.ok
    assert result.details["skipped"] == "disabled"
    assert not (home / "config.yaml").exists()


def test_startup_pull_runs_before_chat_command_when_enabled(tmp_path, monkeypatch):
    remote = _init_bare_remote(tmp_path)
    source_home = tmp_path / "source-home"
    source_checkout = tmp_path / "source-checkout"
    target_home = tmp_path / "target-home"
    target_checkout = tmp_path / "target-checkout"
    _write_profile(source_home, model="openrouter/startup-model")
    assert init_git_sync("github", str(remote), hermes_home=source_home, repo_dir=source_checkout).ok
    assert run_sync_automation_event(
        "exit",
        config={"sync": {"automation": {"push_on_exit": True, "debounce_seconds": 0}}},
        hermes_home=source_home,
        now=1000,
    ).ok

    target_home.mkdir()
    assert init_git_sync("github", str(remote), hermes_home=target_home, repo_dir=target_checkout).ok
    (target_home / "config.yaml").write_text(
        "sync:\n"
        "  automation:\n"
        "    pull_on_startup: true\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(target_home))

    from hermes_cli import main as main_mod

    seen_config: dict[str, str] = {}

    def fake_cmd_chat(args):
        config = yaml.safe_load((target_home / "config.yaml").read_text(encoding="utf-8"))
        seen_config["model"] = config["model"]

    monkeypatch.setattr(main_mod, "cmd_chat", fake_cmd_chat)
    monkeypatch.setattr(sys, "argv", ["hermes", "chat", "-q", "hello"])

    main_mod.main()

    assert seen_config["model"] == "openrouter/startup-model"


def test_exit_push_is_opt_in_and_debounced(tmp_path):
    remote = _init_bare_remote(tmp_path)
    home = tmp_path / "home"
    checkout = tmp_path / "checkout"
    _write_profile(home, model="openrouter/first-model")
    assert init_git_sync("github", str(remote), hermes_home=home, repo_dir=checkout).ok
    config = {"sync": {"automation": {"push_on_exit": True, "debounce_seconds": 300}}}

    first = run_sync_automation_event("exit", config=config, hermes_home=home, now=1000)

    assert first.ok
    assert first.details["pushed"] is True
    assert _remote_commit_count(remote) == 1

    _write_profile(home, model="openrouter/second-model")
    debounced = run_sync_automation_event("exit", config=config, hermes_home=home, now=1001)

    assert debounced.ok
    assert debounced.details["skipped"] == "debounced"
    assert _remote_commit_count(remote) == 1

    later = run_sync_automation_event("exit", config=config, hermes_home=home, now=1401)

    assert later.ok
    assert later.details["pushed"] is True
    assert _remote_commit_count(remote) == 2


def test_config_change_push_is_separate_opt_in(tmp_path):
    remote = _init_bare_remote(tmp_path)
    home = tmp_path / "home"
    checkout = tmp_path / "checkout"
    _write_profile(home, model="openrouter/config-change-model")
    assert init_git_sync("github", str(remote), hermes_home=home, repo_dir=checkout).ok
    disabled = {"sync": {"automation": {"push_on_exit": True, "debounce_seconds": 0}}}

    skipped = run_sync_automation_event(
        "config_change",
        config=disabled,
        hermes_home=home,
        now=1000,
    )

    assert skipped.ok
    assert skipped.details["skipped"] == "disabled"

    enabled = {"sync": {"automation": {"push_on_config_change": True, "debounce_seconds": 0}}}
    pushed = run_sync_automation_event(
        "config_change",
        config=enabled,
        hermes_home=home,
        now=1001,
    )

    assert pushed.ok
    assert pushed.details["pushed"] is True
    assert _remote_commit_count(remote) == 1
