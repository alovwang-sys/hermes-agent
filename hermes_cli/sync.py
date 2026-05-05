"""Portable Hermes profile sync export/import helpers.

This module implements the local, no-network phase of profile sync.  It is
intentionally not a cloud drive for HERMES_HOME: it exports a structured,
portable subset of profile state and rejects runtime state and plaintext
secrets.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from hermes_constants import get_hermes_home
from utils import atomic_yaml_write


SYNC_FORMAT = "hermes-profile-sync"
SYNC_VERSION = 1
MEMORY_CREATED_AT = "1970-01-01T00:00:00Z"
DEFAULT_SYNC_BRANCH = "main"
SYNC_CONFIG_RELATIVE = Path("sync/config.yaml")
SYNC_REPO_RELATIVE = Path("sync/repo")
SYNC_AUTOMATION_STATE_RELATIVE = Path("sync/automation_state.json")
SECRETS_FORMAT = "hermes-profile-sync-env"
SECRETS_VERSION = 1
DEFAULT_SECRETS_PASSPHRASE_ENV = "HERMES_SYNC_PASSPHRASE"

_MISSING = object()

_PORTABLE_ROOT_KEYS = frozenset(
    {
        "model",
        "providers",
        "fallback_providers",
        "credential_pool_strategies",
        "toolsets",
        "agent",
        "compression",
        "prompt_caching",
        "auxiliary",
        "display",
        "dashboard",
        "privacy",
        "tts",
        "stt",
        "voice",
        "human_delay",
        "context",
        "memory",
        "delegation",
        "skills",
        "curator",
        "timezone",
        "personalities",
        "security",
        "cron",
        "code_execution",
        "model_catalog",
        "network",
        "sessions",
        "onboarding",
        "updates",
        "_config_version",
    }
)

_DEVICE_ROOT_KEYS = frozenset(
    {
        "terminal",
        "browser",
        "bedrock",
        "discord",
        "whatsapp",
        "telegram",
        "slack",
        "mattermost",
        "prefill_messages_file",
        "approvals",
        "command_allowlist",
        "quick_commands",
        "hooks",
        "logging",
        "checkpoints",
        "file_read_max_chars",
        "tool_output",
        "honcho",
        "sync",
    }
)

_DEVICE_CONFIG_PATHS = {
    ("skills", "external_dirs"),
    ("auxiliary", "vision", "base_url"),
    ("auxiliary", "web_extract", "base_url"),
    ("auxiliary", "compression", "base_url"),
    ("auxiliary", "session_search", "base_url"),
    ("auxiliary", "skills_hub", "base_url"),
    ("auxiliary", "approval", "base_url"),
    ("auxiliary", "mcp", "base_url"),
    ("auxiliary", "title_generation", "base_url"),
    ("delegation", "base_url"),
}

_SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|secret|password|token|credential|private[_-]?key|client[_-]?secret)",
    re.IGNORECASE,
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9][A-Za-z0-9_-]{12,}"),
    re.compile(r"ghp_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
_URL_CREDENTIAL_RE = re.compile(r"(?P<scheme>https?://)(?P<userinfo>[^/@\s]+(?::[^/@\s]*)?@)")

_FORBIDDEN_NAMES = frozenset(
    {
        ".env",
        "auth.json",
        "state.db",
        "hermes_state.db",
        "response_store.db",
        "gateway.pid",
        "cron.pid",
        "gateway_state.json",
        "processes.json",
        "auth.lock",
        ".hermes_history",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)
_FORBIDDEN_DIRS = frozenset(
    {
        "logs",
        "cache",
        "checkpoints",
        "sandboxes",
        ".ssh",
        "__pycache__",
        ".git",
        "node_modules",
    }
)
_FORBIDDEN_SUFFIXES = (".db-wal", ".db-shm", ".db-journal", ".pyc", ".pyo")
_SKILL_EXPORT_SKIP_DIRS = frozenset({".hub", ".archive", "__pycache__"})


@dataclass
class SyncResult:
    """Result object returned by sync operations."""

    repo: Path
    ok: bool = True
    files_written: list[str] = field(default_factory=list)
    plan: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def as_plan_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "repo": str(self.repo),
            "operations": self.plan,
            "warnings": self.warnings,
            "errors": self.errors,
            "details": self.details,
        }


def run_sync(args) -> None:
    """Argparse entry point for ``hermes sync``."""
    action = getattr(args, "sync_action", None)
    _run_profile_transfer_command(
        action,
        args,
        usage="hermes sync {export,import,doctor,init,status,pull,push} ...",
        allow_git=True,
    )


def run_migrate(args) -> None:
    """Argparse entry point for ``hermes migrate``.

    ``sync`` remains the implementation substrate; ``migrate`` is the
    first-class workflow for moving portable Hermes profile state between
    machines.
    """
    action = getattr(args, "migrate_action", None)
    if action == "verify":
        action = "doctor"
    _run_profile_transfer_command(
        action,
        args,
        usage="hermes migrate {export,import,verify,doctor} ...",
        allow_git=False,
    )


def _run_profile_transfer_command(
    action: str | None,
    args,
    *,
    usage: str,
    allow_git: bool,
) -> None:
    """Dispatch shared portable profile transfer commands."""
    try:
        if action == "export":
            result = export_profile_sync(
                Path(args.out),
                device_id=getattr(args, "device_id", None),
                include_secrets=bool(getattr(args, "include_secrets", False)),
                secrets_passphrase_env=getattr(
                    args,
                    "secrets_passphrase_env",
                    DEFAULT_SECRETS_PASSPHRASE_ENV,
                ),
            )
            _print_export_result(result)
            if not result.ok:
                sys.exit(1)
            return

        if action == "import":
            result = import_profile_sync(
                Path(getattr(args, "source_dir")),
                dry_run=bool(getattr(args, "dry_run", False)),
                device_id=getattr(args, "device_id", None),
                include_secrets=bool(getattr(args, "include_secrets", False)),
                secrets_passphrase_env=getattr(
                    args,
                    "secrets_passphrase_env",
                    DEFAULT_SECRETS_PASSPHRASE_ENV,
                ),
            )
            _print_plan_result(result, dry_run=bool(getattr(args, "dry_run", False)))
            if not result.ok:
                sys.exit(1)
            return

        if action == "doctor":
            result = doctor_sync_repo(Path(args.repo))
            _print_doctor_result(result)
            if not result.ok:
                sys.exit(1)
            return

        if allow_git and action == "init":
            result = init_git_sync(
                getattr(args, "sync_provider", None),
                getattr(args, "repo", None),
                repo_dir=Path(args.repo_dir) if getattr(args, "repo_dir", None) else None,
                branch=getattr(args, "branch", DEFAULT_SYNC_BRANCH),
                device_id=getattr(args, "device_id", None),
            )
            _print_git_result("Initialized Git sync", result)
            if not result.ok:
                sys.exit(1)
            return

        if allow_git and action == "status":
            result = status_git_sync()
            _print_git_result("Git sync status", result)
            if not result.ok:
                sys.exit(1)
            return

        if allow_git and action == "pull":
            result = pull_git_sync(
                dry_run=bool(getattr(args, "dry_run", False)),
                force=bool(getattr(args, "force", False)),
                device_id=getattr(args, "device_id", None),
            )
            _print_git_result("Pulled Git sync", result)
            if not result.ok:
                sys.exit(1)
            return

        if allow_git and action == "push":
            result = push_git_sync(
                force=bool(getattr(args, "force", False)),
                device_id=getattr(args, "device_id", None),
                message=getattr(args, "message", None),
            )
            _print_git_result("Pushed Git sync", result)
            if not result.ok:
                sys.exit(1)
            return
    except SyncError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    print(
        f"usage: {usage}",
        file=sys.stderr,
    )
    sys.exit(2)


class SyncError(RuntimeError):
    """Raised for invalid sync repos or unsafe sync operations."""


def export_profile_sync(
    out_dir: Path,
    *,
    hermes_home: Path | None = None,
    device_id: str | None = None,
    include_secrets: bool = False,
    secrets_passphrase_env: str = DEFAULT_SECRETS_PASSPHRASE_ENV,
) -> SyncResult:
    """Export portable Hermes profile state into *out_dir*."""
    hermes_home = hermes_home or get_hermes_home()
    out_dir = out_dir.expanduser().resolve()
    device_id = normalize_device_id(device_id or default_device_id(hermes_home))
    result = SyncResult(repo=out_dir)

    out_dir.mkdir(parents=True, exist_ok=True)

    portable_config, device_config, config_warnings = split_config_for_export(
        _read_raw_config_from_home(hermes_home)
    )
    result.warnings.extend(config_warnings)

    _write_yaml_file(out_dir / "config" / "global.yaml", portable_config)
    result.files_written.append("config/global.yaml")
    if device_config:
        device_config_path = out_dir / "config" / "devices" / f"{device_id}.yaml"
        _write_yaml_file(device_config_path, device_config)
        result.files_written.append(f"config/devices/{device_id}.yaml")

    soul_src = hermes_home / "SOUL.md"
    if soul_src.is_file():
        if _file_contains_secret(soul_src):
            result.warnings.append("Skipped SOUL.md because it appears to contain a secret")
        else:
            soul_dst = out_dir / "soul" / "SOUL.md"
            _copy_file(soul_src, soul_dst)
            result.files_written.append("soul/SOUL.md")

    memory_entries = _merge_memory_entries(
        _load_memory_entries(out_dir / "memory" / "entries.jsonl"),
        _extract_local_memory_entries(hermes_home, device_id, result.warnings),
        result.warnings,
    )
    _write_memory_entries(out_dir / "memory" / "entries.jsonl", memory_entries)
    result.files_written.append("memory/entries.jsonl")

    skill_manifest = _export_tree(
        hermes_home / "skills",
        out_dir / "skills" / "files",
        result.warnings,
        skip_dirs=_SKILL_EXPORT_SKIP_DIRS,
    )
    _write_yaml_file(
        out_dir / "skills" / "manifest.yaml",
        {"version": 1, "files": skill_manifest},
    )
    result.files_written.append("skills/manifest.yaml")
    result.files_written.extend(f"skills/files/{item['path']}" for item in skill_manifest)

    skin_manifest = _export_tree(
        hermes_home / "skins",
        out_dir / "skins",
        result.warnings,
        skip_dirs=frozenset({"__pycache__"}),
    )
    result.files_written.extend(f"skins/{item['path']}" for item in skin_manifest)

    if include_secrets:
        _export_encrypted_env(
            result,
            hermes_home=hermes_home,
            out_dir=out_dir,
            passphrase_env=secrets_passphrase_env,
        )

    manifest = {
        "format": SYNC_FORMAT,
        "version": SYNC_VERSION,
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "source_device": device_id,
    }
    _write_yaml_file(out_dir / "manifest.yaml", manifest)
    result.files_written.insert(0, "manifest.yaml")

    doctor = doctor_sync_repo(out_dir)
    result.errors.extend(doctor.errors)
    result.ok = not result.errors
    return result


def import_profile_sync(
    source_dir: Path,
    *,
    hermes_home: Path | None = None,
    device_id: str | None = None,
    dry_run: bool = False,
    include_secrets: bool = False,
    secrets_passphrase_env: str = DEFAULT_SECRETS_PASSPHRASE_ENV,
) -> SyncResult:
    """Import portable profile state from *source_dir* into HERMES_HOME."""
    hermes_home = hermes_home or get_hermes_home()
    source_dir = source_dir.expanduser().resolve()
    device_id = normalize_device_id(device_id or default_device_id(hermes_home))
    result = doctor_sync_repo(source_dir)
    result.repo = source_dir
    if not result.ok:
        return result

    local_config = _read_raw_config_from_home(hermes_home)
    remote_config = _compose_remote_config(source_dir, device_id)
    merged_config, config_conflicts, conflict_paths = _merge_config_with_conflicts(
        local_config,
        remote_config,
    )
    if local_config or remote_config:
        _queue_yaml_write(
            result,
            hermes_home / "config.yaml",
            merged_config,
            hermes_home=hermes_home,
        )
    if config_conflicts:
        _queue_config_conflict(
            result,
            hermes_home / "config.yaml",
            config_conflicts,
            conflict_paths,
            hermes_home=hermes_home,
        )

    soul_src = source_dir / "soul" / "SOUL.md"
    if soul_src.is_file():
        _queue_text_or_conflict(
            result,
            source=soul_src,
            target=hermes_home / "SOUL.md",
            hermes_home=hermes_home,
            conflict_suffix=".sync-conflict",
        )

    memory_entries = _merge_memory_entries(
        _load_memory_entries(source_dir / "memory" / "entries.jsonl"),
        _extract_local_memory_entries(hermes_home, device_id, result.warnings),
        result.warnings,
    )
    rendered_memory = _render_memory_entries(memory_entries)
    for rel_path, content in rendered_memory.items():
        _queue_text_write(
            result,
            hermes_home / rel_path,
            content,
            hermes_home=hermes_home,
        )

    _queue_tree_import(
        result,
        source_dir / "skills" / "files",
        hermes_home / "skills",
        hermes_home=hermes_home,
    )
    _queue_tree_import(
        result,
        source_dir / "skins",
        hermes_home / "skins",
        hermes_home=hermes_home,
        skip_names={"manifest.yaml"},
    )

    if include_secrets:
        _queue_encrypted_env_import(
            result,
            source_dir=source_dir,
            hermes_home=hermes_home,
            passphrase_env=secrets_passphrase_env,
        )

    if result.ok and not dry_run:
        _apply_plan(result)
    return result


def doctor_sync_repo(repo_dir: Path) -> SyncResult:
    """Validate a local sync repository."""
    repo_dir = repo_dir.expanduser().resolve()
    result = SyncResult(repo=repo_dir)
    if not repo_dir.exists():
        result.ok = False
        result.errors.append(f"sync repo does not exist: {repo_dir}")
        return result
    if not repo_dir.is_dir():
        result.ok = False
        result.errors.append(f"sync repo is not a directory: {repo_dir}")
        return result

    manifest_path = repo_dir / "manifest.yaml"
    try:
        manifest = _read_yaml_file(manifest_path, required=True)
    except SyncError as exc:
        result.ok = False
        result.errors.append(str(exc))
        return result

    if manifest.get("format") != SYNC_FORMAT:
        result.errors.append("manifest.yaml has invalid or missing format")
    if manifest.get("version") != SYNC_VERSION:
        result.errors.append("manifest.yaml has unsupported version")

    for path in _iter_files(repo_dir):
        rel = path.relative_to(repo_dir)
        if is_forbidden_sync_path(rel):
            result.errors.append(f"forbidden path present in sync repo: {rel.as_posix()}")
        elif _file_contains_secret(path):
            result.errors.append(f"plaintext secret-like value present in sync repo: {rel.as_posix()}")

    result.ok = not result.errors
    return result


def init_git_sync(
    provider: str | None,
    repo: str | None,
    *,
    hermes_home: Path | None = None,
    repo_dir: Path | None = None,
    branch: str = DEFAULT_SYNC_BRANCH,
    device_id: str | None = None,
) -> SyncResult:
    """Configure a Git-backed profile sync checkout for the active profile."""
    hermes_home = hermes_home or get_hermes_home()
    branch = _normalize_branch(branch)
    repo_dir = (repo_dir or hermes_home / SYNC_REPO_RELATIVE).expanduser().resolve()
    result = SyncResult(repo=repo_dir)

    try:
        if provider != "github":
            raise SyncError("sync init currently supports only the github backend")
        if not repo:
            raise SyncError("sync init github requires --repo <owner/repo>")

        remote_url = resolve_git_remote_url(provider, repo)
        device = normalize_device_id(device_id or default_device_id(hermes_home))
        _prepare_git_checkout(remote_url, repo_dir, branch)

        config_path = _sync_config_path(hermes_home)
        config = {
            "provider": provider,
            "repo": repo,
            "remote_url": remote_url,
            "local_dir": str(repo_dir),
            "branch": branch,
            "device_id": device,
            "initialized_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        }
        _write_yaml_file(config_path, config)
        result.files_written.append(_display_local_path(config_path, hermes_home))
        result.details.update(_git_sync_details(config, repo_dir))

        if (repo_dir / "manifest.yaml").exists():
            doctor = doctor_sync_repo(repo_dir)
            result.warnings.extend(doctor.warnings)
            result.errors.extend(doctor.errors)
            result.ok = doctor.ok
    except SyncError as exc:
        result.ok = False
        result.errors.append(str(exc))
    return result


def status_git_sync(
    *,
    hermes_home: Path | None = None,
    fetch: bool = True,
) -> SyncResult:
    """Return the configured Git sync checkout status."""
    hermes_home = hermes_home or get_hermes_home()
    try:
        config = _load_sync_config(hermes_home)
    except SyncError as exc:
        result = SyncResult(repo=hermes_home / SYNC_REPO_RELATIVE, ok=False)
        result.errors.append(str(exc))
        return result

    repo_dir = _sync_repo_dir_from_config(config)
    result = SyncResult(repo=repo_dir)
    try:
        _ensure_is_git_repo(repo_dir)
        branch = _sync_branch_from_config(config)
        if fetch:
            fetch_result = _run_git(["fetch", "--quiet", "origin", branch], cwd=repo_dir, check=False)
            if fetch_result.returncode != 0:
                result.warnings.append(_format_git_warning("fetch", fetch_result))

        result.details.update(_git_sync_details(config, repo_dir))
        result.details["dirty"] = _git_is_dirty(repo_dir)
        result.details.update(_git_ahead_behind(repo_dir, branch))

        manifest_path = repo_dir / "manifest.yaml"
        if manifest_path.exists():
            doctor = doctor_sync_repo(repo_dir)
            result.warnings.extend(doctor.warnings)
            result.errors.extend(doctor.errors)
        else:
            result.warnings.append("sync repo has no manifest.yaml yet; run hermes sync push")
        result.ok = not result.errors
    except SyncError as exc:
        result.ok = False
        result.errors.append(str(exc))
    return result


def pull_git_sync(
    *,
    hermes_home: Path | None = None,
    dry_run: bool = False,
    force: bool = False,
    device_id: str | None = None,
) -> SyncResult:
    """Pull the configured Git sync repo and import its profile state."""
    hermes_home = hermes_home or get_hermes_home()
    try:
        config = _load_sync_config(hermes_home)
    except SyncError as exc:
        result = SyncResult(repo=hermes_home / SYNC_REPO_RELATIVE, ok=False)
        result.errors.append(str(exc))
        return result

    repo_dir = _sync_repo_dir_from_config(config)
    result = SyncResult(repo=repo_dir)
    try:
        _ensure_is_git_repo(repo_dir)
        branch = _sync_branch_from_config(config)
        if _git_is_dirty(repo_dir):
            if not force:
                raise SyncError(
                    "sync repo is dirty; commit or discard changes before pull, "
                    "or rerun with --force to discard the sync checkout changes"
                )
            _discard_repo_changes(repo_dir)

        _run_git(["fetch", "origin", branch], cwd=repo_dir)
        if _git_ref_exists(repo_dir, f"refs/remotes/origin/{branch}"):
            if _git_has_head(repo_dir):
                _run_git(["merge", "--ff-only", f"origin/{branch}"], cwd=repo_dir)
            else:
                _run_git(["checkout", "-B", branch, f"origin/{branch}"], cwd=repo_dir)
        else:
            raise SyncError(f"remote branch origin/{branch} was not found")

        device = normalize_device_id(device_id or config.get("device_id") or default_device_id(hermes_home))
        imported = import_profile_sync(repo_dir, hermes_home=hermes_home, dry_run=dry_run, device_id=device)
        result.ok = imported.ok
        result.files_written.extend(imported.files_written)
        result.plan.extend(imported.plan)
        result.warnings.extend(imported.warnings)
        result.errors.extend(imported.errors)
        result.details.update(_git_sync_details(config, repo_dir))
        result.details["dry_run"] = dry_run
        result.details.update(_git_ahead_behind(repo_dir, branch))
    except SyncError as exc:
        result.ok = False
        result.errors.append(str(exc))
    return result


def push_git_sync(
    *,
    hermes_home: Path | None = None,
    force: bool = False,
    device_id: str | None = None,
    message: str | None = None,
) -> SyncResult:
    """Export the active profile, commit it to the sync repo, and push."""
    hermes_home = hermes_home or get_hermes_home()
    try:
        config = _load_sync_config(hermes_home)
    except SyncError as exc:
        result = SyncResult(repo=hermes_home / SYNC_REPO_RELATIVE, ok=False)
        result.errors.append(str(exc))
        return result

    repo_dir = _sync_repo_dir_from_config(config)
    result = SyncResult(repo=repo_dir)
    try:
        _ensure_is_git_repo(repo_dir)
        branch = _sync_branch_from_config(config)
        _ensure_git_branch(repo_dir, branch)
        if _git_is_dirty(repo_dir):
            if not force:
                raise SyncError(
                    "sync repo is dirty; commit or discard changes before push, "
                    "or rerun with --force to discard the sync checkout changes"
                )
            _discard_repo_changes(repo_dir)

        device = normalize_device_id(device_id or config.get("device_id") or default_device_id(hermes_home))
        exported = export_profile_sync(repo_dir, hermes_home=hermes_home, device_id=device)
        result.ok = exported.ok
        result.files_written.extend(exported.files_written)
        result.warnings.extend(exported.warnings)
        result.errors.extend(exported.errors)
        if not exported.ok:
            return result

        if not _git_is_dirty(repo_dir):
            result.details.update(_git_sync_details(config, repo_dir))
            result.details["pushed"] = False
            result.details["message"] = "no profile changes to push"
            return result

        _run_git(["add", "-A"], cwd=repo_dir)
        if _git_has_staged_changes(repo_dir):
            commit_message = message or f"Sync Hermes profile from {device}"
            _run_git(
                ["commit", "-m", commit_message],
                cwd=repo_dir,
                git_options=[
                    "-c",
                    "user.name=Hermes Sync",
                    "-c",
                    "user.email=hermes-sync@localhost",
                ],
            )
        _run_git(["push", "origin", branch], cwd=repo_dir)
        result.details.update(_git_sync_details(config, repo_dir))
        result.details["pushed"] = True
        result.details.update(_git_ahead_behind(repo_dir, branch))
    except SyncError as exc:
        result.ok = False
        result.errors.append(str(exc))
    return result


def run_sync_automation_event(
    event: str,
    *,
    config: dict[str, Any],
    hermes_home: Path | None = None,
    now: float | None = None,
) -> SyncResult:
    """Run an opt-in profile sync automation event.

    Automation is deliberately event-driven and never runs in the background.
    Callers invoke ``startup`` before creating an agent conversation and
    ``exit`` / ``config_change`` after user-facing work has completed.
    """
    hermes_home = hermes_home or get_hermes_home()
    now = time.time() if now is None else now
    result = SyncResult(repo=hermes_home / SYNC_REPO_RELATIVE)
    result.details["automation_event"] = event

    settings = _sync_automation_settings(config)
    if event == "startup":
        if not settings["pull_on_startup"]:
            result.details["skipped"] = "disabled"
            return result
        pulled = pull_git_sync(hermes_home=hermes_home)
        pulled.details["automation_event"] = event
        return pulled

    if event == "exit":
        enabled = settings["push_on_exit"]
    elif event == "config_change":
        enabled = settings["push_on_config_change"]
    else:
        result.details["skipped"] = "unsupported_event"
        return result

    if not enabled:
        result.details["skipped"] = "disabled"
        return result
    if _sync_automation_debounced(hermes_home, settings["debounce_seconds"], now):
        result.details["skipped"] = "debounced"
        return result

    pushed = push_git_sync(hermes_home=hermes_home)
    pushed.details["automation_event"] = event
    if pushed.ok:
        _write_sync_automation_state(
            hermes_home,
            {
                "last_push_at": now,
                "last_push_event": event,
            },
        )
    return pushed


def _sync_automation_settings(config: dict[str, Any]) -> dict[str, Any]:
    sync_config = config.get("sync", {})
    if not isinstance(sync_config, dict):
        sync_config = {}
    automation = sync_config.get("automation", {})
    if not isinstance(automation, dict):
        automation = {}
    return {
        "pull_on_startup": _config_bool(automation.get("pull_on_startup"), False),
        "push_on_exit": _config_bool(automation.get("push_on_exit"), False),
        "push_on_config_change": _config_bool(
            automation.get("push_on_config_change"),
            False,
        ),
        "debounce_seconds": _config_nonnegative_int(
            automation.get("debounce_seconds"),
            300,
        ),
    }


def _config_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    if value is None:
        return default
    return bool(value)


def _config_nonnegative_int(value: Any, default: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(0, parsed)


def _sync_automation_debounced(hermes_home: Path, debounce_seconds: int, now: float) -> bool:
    if debounce_seconds <= 0:
        return False
    state = _read_sync_automation_state(hermes_home)
    last_push_at = state.get("last_push_at")
    if not isinstance(last_push_at, (int, float)):
        return False
    return now - float(last_push_at) < debounce_seconds


def _read_sync_automation_state(hermes_home: Path) -> dict[str, Any]:
    path = hermes_home / SYNC_AUTOMATION_STATE_RELATIVE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_sync_automation_state(hermes_home: Path, state: dict[str, Any]) -> None:
    path = hermes_home / SYNC_AUTOMATION_STATE_RELATIVE
    _atomic_text_write(path, json.dumps(state, sort_keys=True) + "\n")


def _export_encrypted_env(
    result: SyncResult,
    *,
    hermes_home: Path,
    out_dir: Path,
    passphrase_env: str,
) -> None:
    env_path = hermes_home / ".env"
    if not env_path.exists():
        result.warnings.append("Skipped encrypted secrets export because .env does not exist")
        return
    try:
        plaintext = env_path.read_text(encoding="utf-8")
        encrypted = _encrypt_secrets_text(plaintext, _secrets_passphrase(passphrase_env))
    except SyncError as exc:
        result.errors.append(str(exc))
        return
    except OSError as exc:
        result.errors.append(f"could not read .env for encrypted secrets export: {exc}")
        return
    secrets_path = out_dir / "secrets" / ".env.age"
    _atomic_text_write(secrets_path, encrypted)
    result.files_written.append("secrets/.env.age")


def _queue_encrypted_env_import(
    result: SyncResult,
    *,
    source_dir: Path,
    hermes_home: Path,
    passphrase_env: str,
) -> None:
    secrets_path = source_dir / "secrets" / ".env.age"
    if not secrets_path.exists():
        result.warnings.append("Skipped encrypted secrets import because secrets/.env.age is missing")
        return
    try:
        plaintext = _decrypt_secrets_text(
            secrets_path.read_text(encoding="utf-8"),
            _secrets_passphrase(passphrase_env),
        )
    except SyncError as exc:
        result.ok = False
        result.errors.append(str(exc))
        return
    except OSError as exc:
        result.ok = False
        result.errors.append(f"could not read encrypted secrets file: {exc}")
        return
    _queue_text_write(
        result,
        hermes_home / ".env",
        plaintext,
        hermes_home=hermes_home,
        source="secrets/.env.age",
    )


def _secrets_passphrase(passphrase_env: str) -> str:
    env_name = (passphrase_env or DEFAULT_SECRETS_PASSPHRASE_ENV).strip()
    if not env_name:
        raise SyncError("encrypted secrets passphrase env var name cannot be empty")
    passphrase = os.environ.get(env_name, "")
    if not passphrase:
        raise SyncError(
            f"encrypted secrets sync requires passphrase in ${env_name}; "
            "set it in the process environment and rerun with --include-secrets"
        )
    return passphrase


def _encrypt_secrets_text(plaintext: str, passphrase: str) -> str:
    salt = os.urandom(16)
    fernet = _secrets_fernet(passphrase, salt)
    token = fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
    envelope = {
        "format": SECRETS_FORMAT,
        "version": SECRETS_VERSION,
        "cipher": "fernet-aes128-cbc-hmac-sha256",
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": 390_000,
        "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
        "ciphertext": token,
    }
    return yaml.safe_dump(envelope, sort_keys=False)


def _decrypt_secrets_text(encrypted: str, passphrase: str) -> str:
    try:
        envelope = yaml.safe_load(encrypted) or {}
    except yaml.YAMLError as exc:
        raise SyncError(f"invalid encrypted secrets envelope: {exc}") from exc
    if not isinstance(envelope, dict):
        raise SyncError("invalid encrypted secrets envelope: expected mapping")
    if envelope.get("format") != SECRETS_FORMAT or envelope.get("version") != SECRETS_VERSION:
        raise SyncError("encrypted secrets file has unsupported format or version")
    try:
        salt = base64.urlsafe_b64decode(str(envelope["salt"]).encode("ascii"))
        ciphertext = str(envelope["ciphertext"]).encode("ascii")
    except (KeyError, ValueError) as exc:
        raise SyncError("encrypted secrets file is missing required fields") from exc
    try:
        plaintext = _secrets_fernet(passphrase, salt).decrypt(ciphertext)
    except Exception as exc:
        raise SyncError("encrypted secrets could not be decrypted with the provided passphrase") from exc
    return plaintext.decode("utf-8")


def _secrets_fernet(passphrase: str, salt: bytes):
    try:
        from cryptography.fernet import Fernet
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    except ImportError as exc:
        raise SyncError("encrypted secrets sync requires cryptography to be installed") from exc

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
    return Fernet(key)


def split_config_for_export(config: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    """Split raw config into portable and device-local sync config maps."""
    portable: dict[str, Any] = {}
    device: dict[str, Any] = {}
    warnings: list[str] = []

    for key, value in config.items():
        path = (str(key),)
        if _is_secret_key(str(key)):
            warnings.append(f"Skipped config.{key}: secret-like key")
            continue
        if key in _DEVICE_ROOT_KEYS:
            scrubbed = _scrub_export_value(value, path, warnings)
            if scrubbed is not _MISSING:
                device[key] = scrubbed
            continue
        if key not in _PORTABLE_ROOT_KEYS:
            warnings.append(f"Kept config.{key} local: unknown sync ownership")
            continue

        p_value, d_value = _split_portable_value(value, path, warnings)
        if p_value is not _MISSING:
            portable[key] = p_value
        if d_value is not _MISSING:
            device[key] = d_value

    return portable, device, warnings


def normalize_device_id(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", value.strip()).strip("-").lower()
    if not slug:
        raise SyncError("device id cannot be empty")
    if len(slug) > 80:
        slug = slug[:80].rstrip("-_")
    return slug


def default_device_id(hermes_home: Path) -> str:
    host = platform.node() or "device"
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", host.lower()).strip("-") or "device"
    digest = hashlib.sha256(str(hermes_home.expanduser().resolve()).encode("utf-8")).hexdigest()[:8]
    return f"{slug}-{digest}"


def resolve_git_remote_url(provider: str, repo: str) -> str:
    """Resolve a sync backend repo argument to a Git remote URL."""
    repo = repo.strip()
    if not repo:
        raise SyncError("sync repo cannot be empty")
    if repo.startswith(("https://", "http://", "ssh://", "git@", "file://")):
        return repo
    if repo.startswith(("~", ".", "/")):
        return str(Path(repo).expanduser())
    if provider == "github":
        normalized = repo.rstrip("/")
        if normalized.endswith(".git"):
            normalized = normalized[:-4]
        if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", normalized):
            return f"https://github.com/{normalized}.git"
    raise SyncError("github sync repo must be owner/repo, a Git URL, or a local path")


def _normalize_branch(branch: str | None) -> str:
    value = (branch or DEFAULT_SYNC_BRANCH).strip()
    if not value:
        raise SyncError("sync branch cannot be empty")
    if re.search(r"[\s~^:?*\\[]", value) or value.startswith(("-", ".")) or value.endswith((".", "/")):
        raise SyncError(f"invalid sync branch: {value}")
    return value


def _sync_config_path(hermes_home: Path) -> Path:
    return hermes_home / SYNC_CONFIG_RELATIVE


def _load_sync_config(hermes_home: Path) -> dict[str, Any]:
    path = _sync_config_path(hermes_home)
    if not path.exists():
        raise SyncError("sync is not initialized; run hermes sync init github --repo <owner/repo>")
    config = _read_yaml_file(path, required=True)
    if config.get("provider") != "github":
        raise SyncError("sync config has unsupported provider")
    if not config.get("remote_url"):
        raise SyncError("sync config is missing remote_url")
    if not config.get("local_dir"):
        raise SyncError("sync config is missing local_dir")
    return config


def _sync_repo_dir_from_config(config: dict[str, Any]) -> Path:
    return Path(str(config["local_dir"])).expanduser().resolve()


def _sync_branch_from_config(config: dict[str, Any]) -> str:
    return _normalize_branch(str(config.get("branch") or DEFAULT_SYNC_BRANCH))


def _prepare_git_checkout(remote_url: str, repo_dir: Path, branch: str) -> None:
    repo_dir = repo_dir.expanduser().resolve()
    if (repo_dir / ".git").exists():
        _ensure_origin_remote(repo_dir, remote_url)
        _ensure_git_branch(repo_dir, branch)
        return

    if repo_dir.exists() and any(repo_dir.iterdir()):
        raise SyncError(f"sync repo directory exists but is not a Git checkout: {repo_dir}")

    repo_dir.parent.mkdir(parents=True, exist_ok=True)
    clone = _run_git(["clone", remote_url, str(repo_dir)], cwd=repo_dir.parent, check=False)
    if clone.returncode != 0:
        raise SyncError(_format_git_failure("clone", clone))
    _ensure_origin_remote(repo_dir, remote_url)
    _ensure_git_branch(repo_dir, branch)


def _ensure_is_git_repo(repo_dir: Path) -> None:
    if not (repo_dir / ".git").exists():
        raise SyncError(f"sync repo is not a Git checkout: {repo_dir}")


def _ensure_origin_remote(repo_dir: Path, remote_url: str) -> None:
    existing = _run_git(["remote", "get-url", "origin"], cwd=repo_dir, check=False)
    if existing.returncode == 0:
        if existing.stdout.strip() != remote_url:
            _run_git(["remote", "set-url", "origin", remote_url], cwd=repo_dir)
        return
    _run_git(["remote", "add", "origin", remote_url], cwd=repo_dir)


def _ensure_git_branch(repo_dir: Path, branch: str) -> None:
    if not _git_has_head(repo_dir):
        if _git_ref_exists(repo_dir, f"refs/remotes/origin/{branch}"):
            _run_git(["checkout", "-B", branch, f"origin/{branch}"], cwd=repo_dir)
        else:
            _run_git(["checkout", "-B", branch], cwd=repo_dir)
        return

    current = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_dir).stdout.strip()
    if current == branch:
        return
    if _git_ref_exists(repo_dir, f"refs/heads/{branch}"):
        _run_git(["checkout", branch], cwd=repo_dir)
    elif _git_ref_exists(repo_dir, f"refs/remotes/origin/{branch}"):
        _run_git(["checkout", "-B", branch, f"origin/{branch}"], cwd=repo_dir)
    else:
        _run_git(["checkout", "-B", branch], cwd=repo_dir)


def _git_has_head(repo_dir: Path) -> bool:
    return _run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0


def _git_ref_exists(repo_dir: Path, ref: str) -> bool:
    return _run_git(["show-ref", "--verify", "--quiet", ref], cwd=repo_dir, check=False).returncode == 0


def _git_is_dirty(repo_dir: Path) -> bool:
    status = _run_git(["status", "--porcelain"], cwd=repo_dir)
    return bool(status.stdout.strip())


def _git_has_staged_changes(repo_dir: Path) -> bool:
    diff = _run_git(["diff", "--cached", "--quiet"], cwd=repo_dir, check=False)
    return diff.returncode == 1


def _git_ahead_behind(repo_dir: Path, branch: str) -> dict[str, int | None]:
    if not _git_has_head(repo_dir) or not _git_ref_exists(repo_dir, f"refs/remotes/origin/{branch}"):
        return {"ahead": None, "behind": None}
    counts = _run_git(
        ["rev-list", "--left-right", "--count", f"origin/{branch}...HEAD"],
        cwd=repo_dir,
        check=False,
    )
    if counts.returncode != 0:
        return {"ahead": None, "behind": None}
    parts = counts.stdout.strip().split()
    if len(parts) != 2:
        return {"ahead": None, "behind": None}
    behind, ahead = int(parts[0]), int(parts[1])
    return {"ahead": ahead, "behind": behind}


def _discard_repo_changes(repo_dir: Path) -> None:
    if _git_has_head(repo_dir):
        _run_git(["reset", "--hard", "HEAD"], cwd=repo_dir)
        _run_git(["clean", "-fd"], cwd=repo_dir)
        return
    for child in repo_dir.iterdir():
        if child.name == ".git":
            continue
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()


def _git_sync_details(config: dict[str, Any], repo_dir: Path) -> dict[str, Any]:
    return {
        "provider": config.get("provider"),
        "repo": _redact_url_credentials(config.get("repo")),
        "remote_url": _redact_url_credentials(config.get("remote_url")),
        "local_dir": str(repo_dir),
        "branch": config.get("branch") or DEFAULT_SYNC_BRANCH,
        "device_id": config.get("device_id"),
    }


def _run_git(
    args: list[str],
    *,
    cwd: Path,
    check: bool = True,
    git_options: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = ["git"]
    if git_options:
        cmd.extend(git_options)
    cmd.extend(args)
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise SyncError("git is not installed or not in PATH") from exc
    if check and result.returncode != 0:
        raise SyncError(_format_git_failure(" ".join(args), result))
    return result


def _format_git_failure(action: str, result: subprocess.CompletedProcess[str]) -> str:
    detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
    return _redact_url_credentials(f"git {action} failed: {detail}")


def _format_git_warning(action: str, result: subprocess.CompletedProcess[str]) -> str:
    detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
    return _redact_url_credentials(f"git {action} warning: {detail}")


def _redact_url_credentials(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    return _URL_CREDENTIAL_RE.sub(r"\g<scheme>***@", value)


def is_forbidden_sync_path(rel_path: Path) -> bool:
    parts = rel_path.parts
    if any(part in _FORBIDDEN_DIRS for part in parts):
        return True
    name = rel_path.name
    if name in _FORBIDDEN_NAMES:
        return True
    if name.endswith(_FORBIDDEN_SUFFIXES):
        return True
    if name.endswith((".history", "_history")) and "shell" in name:
        return True
    return False


def _split_portable_value(
    value: Any,
    path: tuple[str, ...],
    warnings: list[str],
) -> tuple[Any, Any]:
    if _is_secret_key(path[-1]):
        warnings.append(f"Skipped config.{'.'.join(path)}: secret-like key")
        return _MISSING, _MISSING
    if _is_secret_scalar(value):
        warnings.append(f"Skipped config.{'.'.join(path)}: secret-like value")
        return _MISSING, _MISSING
    if _is_device_config_path(path, value):
        scrubbed = _scrub_export_value(value, path, warnings)
        return _MISSING, scrubbed
    if isinstance(value, dict):
        p_map: dict[str, Any] = {}
        d_map: dict[str, Any] = {}
        for child_key, child_value in value.items():
            p_child, d_child = _split_portable_value(
                child_value, path + (str(child_key),), warnings
            )
            if p_child is not _MISSING:
                p_map[child_key] = p_child
            if d_child is not _MISSING:
                d_map[child_key] = d_child
        return (p_map if p_map else _MISSING, d_map if d_map else _MISSING)
    if isinstance(value, list):
        clean = []
        for idx, item in enumerate(value):
            scrubbed = _scrub_export_value(item, path + (str(idx),), warnings)
            if scrubbed is not _MISSING:
                clean.append(scrubbed)
        return (clean, _MISSING)
    return value, _MISSING


def _scrub_export_value(value: Any, path: tuple[str, ...], warnings: list[str]) -> Any:
    if _is_secret_key(path[-1]):
        warnings.append(f"Skipped config.{'.'.join(path)}: secret-like key")
        return _MISSING
    if _is_secret_scalar(value):
        warnings.append(f"Skipped config.{'.'.join(path)}: secret-like value")
        return _MISSING
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, child in value.items():
            scrubbed = _scrub_export_value(child, path + (str(key),), warnings)
            if scrubbed is not _MISSING:
                out[key] = scrubbed
        return out
    if isinstance(value, list):
        out_list = []
        for idx, child in enumerate(value):
            scrubbed = _scrub_export_value(child, path + (str(idx),), warnings)
            if scrubbed is not _MISSING:
                out_list.append(scrubbed)
        return out_list
    return value


def _is_device_config_path(path: tuple[str, ...], value: Any) -> bool:
    if path in _DEVICE_CONFIG_PATHS:
        return True
    key = path[-1].lower()
    if key in {"cwd", "path", "paths", "dir", "directory", "file", "files"}:
        return True
    if key.endswith(("_path", "_dir", "_file")):
        return True
    if isinstance(value, str):
        expanded = os.path.expanduser(os.path.expandvars(value))
        if os.path.isabs(expanded):
            return True
        lower = value.lower()
        if lower.startswith(("http://localhost", "https://localhost", "http://127.", "https://127.")):
            return True
    return False


def _is_secret_key(key: str) -> bool:
    if key.lower() in {
        "key_env",
        "requires_env",
        "env_passthrough",
        "credential_pool_strategies",
    }:
        return False
    return bool(_SECRET_KEY_RE.search(key))


def _is_secret_scalar(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return any(pattern.search(value) for pattern in _SECRET_VALUE_PATTERNS)


def _file_contains_secret(path: Path) -> bool:
    try:
        if path.stat().st_size > 2_000_000:
            return False
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return _is_secret_scalar(content)


def _compose_remote_config(source_dir: Path, device_id: str) -> dict[str, Any]:
    global_cfg = _read_yaml_file(source_dir / "config" / "global.yaml", required=False)
    device_cfg = _read_yaml_file(
        source_dir / "config" / "devices" / f"{device_id}.yaml",
        required=False,
    )
    return _deep_merge_dicts(global_cfg, device_cfg)


def _deep_merge_dicts(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge_dicts(merged[key], value)
        else:
            merged[key] = value
    return merged


def _merge_config_with_conflicts(
    local: dict[str, Any],
    remote: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    merged, conflicts, paths = _merge_config_node(local, remote, ("config",))
    return merged if isinstance(merged, dict) else {}, conflicts if isinstance(conflicts, dict) else {}, paths


def _merge_config_node(
    local: Any,
    remote: Any,
    path: tuple[str, ...],
) -> tuple[Any, Any, list[str]]:
    if remote is _MISSING:
        return copy.deepcopy(local), _MISSING, []
    if local is _MISSING:
        return copy.deepcopy(remote), _MISSING, []
    if local == remote:
        return copy.deepcopy(local), _MISSING, []
    if isinstance(local, dict) and isinstance(remote, dict):
        merged: dict[str, Any] = {}
        conflicts: dict[str, Any] = {}
        conflict_paths: list[str] = []
        keys = list(local.keys()) + [key for key in remote.keys() if key not in local]
        for key in keys:
            child_local = local.get(key, _MISSING)
            child_remote = remote.get(key, _MISSING)
            child_merged, child_conflict, child_paths = _merge_config_node(
                child_local,
                child_remote,
                path + (str(key),),
            )
            if child_merged is not _MISSING:
                merged[key] = child_merged
            if child_conflict is not _MISSING:
                conflicts[key] = child_conflict
            conflict_paths.extend(child_paths)
        return merged, conflicts if conflicts else _MISSING, conflict_paths
    return copy.deepcopy(local), copy.deepcopy(remote), [".".join(path)]


def _queue_config_conflict(
    result: SyncResult,
    target: Path,
    conflict_data: dict[str, Any],
    conflict_paths: list[str],
    *,
    hermes_home: Path,
) -> None:
    text = yaml.safe_dump(
        conflict_data,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
    )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]
    conflict_target = target.with_name(f"{target.name}.sync-conflict-{digest}")
    _queue_text_write(
        result,
        conflict_target,
        text,
        hermes_home=hermes_home,
        action="write_conflict",
        source="remote config values",
    )
    shown_paths = ", ".join(conflict_paths[:5])
    extra = "" if len(conflict_paths) <= 5 else f", +{len(conflict_paths) - 5} more"
    result.warnings.append(
        f"Config conflicts at {shown_paths}{extra}; kept local values and wrote remote "
        f"values to {_display_local_path(conflict_target, hermes_home)}"
    )


def _extract_local_memory_entries(
    hermes_home: Path,
    device_id: str,
    warnings: list[str],
) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for filename, target in (("MEMORY.md", "memory"), ("USER.md", "user")):
        path = hermes_home / "memories" / filename
        if not path.is_file():
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            warnings.append(f"Skipped memories/{filename}: {exc}")
            continue
        for raw_line in lines:
            content = raw_line.strip()
            if not content or content.startswith("#"):
                continue
            if _is_secret_scalar(content):
                warnings.append(f"Skipped memories/{filename} entry: secret-like value")
                continue
            entry_id = _memory_id(target, content)
            entries[entry_id] = {
                "id": entry_id,
                "target": target,
                "content": content,
                "source_device": device_id,
                "created_at": MEMORY_CREATED_AT,
                "updated_at": "",
                "deleted": False,
            }
    return entries


def _memory_id(target: str, content: str) -> str:
    digest = hashlib.sha256(f"{target}\0{content}".encode("utf-8")).hexdigest()[:24]
    return f"mem_{digest}"


def _load_memory_entries(path: Path) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return entries
    with path.open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SyncError(f"invalid memory JSONL at {path}:{line_no}: {exc}") from exc
            if not isinstance(entry, dict):
                raise SyncError(f"invalid memory entry at {path}:{line_no}: expected object")
            entry_id = str(entry.get("id") or "")
            target = entry.get("target")
            content = entry.get("content")
            if not entry_id or target not in {"memory", "user"} or not isinstance(content, str):
                raise SyncError(f"invalid memory entry at {path}:{line_no}: missing id/target/content")
            entries[entry_id] = entry
    return entries


def _merge_memory_entries(
    remote_entries: dict[str, dict[str, Any]],
    local_entries: dict[str, dict[str, Any]],
    warnings: list[str],
) -> dict[str, dict[str, Any]]:
    merged = {key: copy.deepcopy(value) for key, value in remote_entries.items()}
    for entry_id, local_entry in local_entries.items():
        remote_entry = merged.get(entry_id)
        if remote_entry is None:
            merged[entry_id] = copy.deepcopy(local_entry)
            continue
        merged[entry_id] = _choose_memory_entry(entry_id, remote_entry, local_entry, warnings)
    return merged


def _choose_memory_entry(
    entry_id: str,
    remote_entry: dict[str, Any],
    local_entry: dict[str, Any],
    warnings: list[str],
) -> dict[str, Any]:
    remote_ts = _memory_entry_timestamp(remote_entry)
    local_ts = _memory_entry_timestamp(local_entry)
    if remote_ts > local_ts:
        return copy.deepcopy(remote_entry)
    if local_ts > remote_ts:
        return copy.deepcopy(local_entry)
    if bool(remote_entry.get("deleted")) and not bool(local_entry.get("deleted")):
        return copy.deepcopy(remote_entry)
    if bool(local_entry.get("deleted")) and not bool(remote_entry.get("deleted")):
        return copy.deepcopy(local_entry)
    if (
        remote_entry.get("target") != local_entry.get("target")
        or remote_entry.get("content") != local_entry.get("content")
    ):
        warnings.append(
            f"Memory entry {entry_id} has conflicting content with the same id; kept local entry"
        )
        return copy.deepcopy(local_entry)
    return copy.deepcopy(local_entry)


def _memory_entry_timestamp(entry: dict[str, Any]) -> datetime:
    for key in ("updated_at", "created_at"):
        value = entry.get(key)
        if not isinstance(value, str) or not value:
            continue
        normalized = value.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    return datetime.min.replace(tzinfo=timezone.utc)


def _write_memory_entries(path: Path, entries: dict[str, dict[str, Any]]) -> None:
    lines = [
        json.dumps(entries[key], sort_keys=True, ensure_ascii=False)
        for key in sorted(entries)
    ]
    _atomic_text_write(path, "\n".join(lines) + ("\n" if lines else ""))


def _render_memory_entries(entries: dict[str, dict[str, Any]]) -> dict[Path, str]:
    by_target = {"memory": [], "user": []}
    seen_by_target = {"memory": set(), "user": set()}
    for key in sorted(entries):
        entry = entries[key]
        if entry.get("deleted"):
            continue
        target = entry.get("target")
        content = str(entry.get("content", "")).strip()
        if target in by_target and content and content not in seen_by_target[target]:
            by_target[target].append(content)
            seen_by_target[target].add(content)

    rendered: dict[Path, str] = {}
    if by_target["memory"]:
        rendered[Path("memories/MEMORY.md")] = "# Memory\n\n" + "\n".join(by_target["memory"]) + "\n"
    if by_target["user"]:
        rendered[Path("memories/USER.md")] = "# User Profile\n\n" + "\n".join(by_target["user"]) + "\n"
    return rendered


def _export_tree(
    src_root: Path,
    dst_root: Path,
    warnings: list[str],
    *,
    skip_dirs: frozenset[str],
) -> list[dict[str, str]]:
    if dst_root.exists():
        shutil.rmtree(dst_root)
    manifest: list[dict[str, str]] = []
    if not src_root.is_dir():
        return manifest

    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        dirnames[:] = [name for name in dirnames if name not in skip_dirs]
        base = Path(dirpath)
        for filename in filenames:
            src = base / filename
            rel = src.relative_to(src_root)
            if is_forbidden_sync_path(rel):
                warnings.append(f"Skipped {src_root.name}/{rel.as_posix()}: forbidden path")
                continue
            if _file_contains_secret(src):
                warnings.append(f"Skipped {src_root.name}/{rel.as_posix()}: secret-like content")
                continue
            dst = dst_root / rel
            _copy_file(src, dst)
            manifest.append({"path": rel.as_posix(), "sha256": _sha256_file(src)})
    return sorted(manifest, key=lambda item: item["path"])


def _queue_tree_import(
    result: SyncResult,
    src_root: Path,
    dst_root: Path,
    *,
    hermes_home: Path,
    skip_names: set[str] | None = None,
) -> None:
    if not src_root.is_dir():
        return
    skip_names = skip_names or set()
    for src in _iter_files(src_root):
        rel = src.relative_to(src_root)
        if src.name in skip_names or is_forbidden_sync_path(rel):
            continue
        _queue_bytes_write(result, src, dst_root / rel, hermes_home=hermes_home)


def _queue_yaml_write(
    result: SyncResult,
    target: Path,
    data: dict[str, Any],
    *,
    hermes_home: Path,
) -> None:
    text = yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True)
    _queue_text_write(result, target, text, hermes_home=hermes_home)


def _queue_text_or_conflict(
    result: SyncResult,
    *,
    source: Path,
    target: Path,
    hermes_home: Path,
    conflict_suffix: str,
) -> None:
    remote = source.read_text(encoding="utf-8")
    if not target.exists():
        _queue_text_write(result, target, remote, hermes_home=hermes_home)
        return
    local = target.read_text(encoding="utf-8", errors="ignore")
    if local == remote:
        return
    digest = hashlib.sha256(remote.encode("utf-8")).hexdigest()[:8]
    conflict_target = target.with_name(f"{target.name}{conflict_suffix}-{digest}")
    _queue_text_write(
        result,
        conflict_target,
        remote,
        hermes_home=hermes_home,
        action="write_conflict",
        source=str(source),
    )
    result.warnings.append(
        f"Conflict for {_display_local_path(target, hermes_home)}; wrote remote copy to "
        f"{_display_local_path(conflict_target, hermes_home)}"
    )


def _queue_text_write(
    result: SyncResult,
    target: Path,
    text: str,
    *,
    hermes_home: Path,
    action: str = "write",
    source: str | None = None,
) -> None:
    old = None
    if target.exists():
        old = target.read_text(encoding="utf-8", errors="ignore")
    if old == text:
        return
    result.plan.append(
        {
            "action": action,
            "target": _display_local_path(target, hermes_home),
            "source": source,
            "bytes": len(text.encode("utf-8")),
            "_kind": "text",
            "_target": str(target),
            "_content": text,
        }
    )


def _queue_bytes_write(
    result: SyncResult,
    source: Path,
    target: Path,
    *,
    hermes_home: Path,
) -> None:
    new_bytes = source.read_bytes()
    if target.exists() and target.read_bytes() == new_bytes:
        return
    result.plan.append(
        {
            "action": "write",
            "target": _display_local_path(target, hermes_home),
            "source": str(source),
            "bytes": len(new_bytes),
            "_kind": "bytes",
            "_target": str(target),
            "_source": str(source),
        }
    )


def _apply_plan(result: SyncResult) -> None:
    for op in result.plan:
        target = Path(op["_target"])
        if op["_kind"] == "text":
            _atomic_text_write(target, op["_content"])
        elif op["_kind"] == "bytes":
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(op["_source"], target)
        if target.name == ".env":
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        result.files_written.append(op["target"])


def _display_local_path(path: Path, hermes_home: Path) -> str:
    try:
        return path.relative_to(hermes_home).as_posix()
    except ValueError:
        return str(path)


def _read_yaml_file(path: Path, *, required: bool) -> dict[str, Any]:
    if not path.exists():
        if required:
            raise SyncError(f"missing required file: {path}")
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise SyncError(f"invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SyncError(f"invalid YAML in {path}: expected mapping")
    return data


def _read_raw_config_from_home(hermes_home: Path) -> dict[str, Any]:
    path = hermes_home / "config.yaml"
    if not path.exists():
        return {}
    return _read_yaml_file(path, required=False)


def _write_yaml_file(path: Path, data: dict[str, Any]) -> None:
    atomic_yaml_write(path, data, sort_keys=False)


def _copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def _iter_files(root: Path):
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [name for name in dirnames if name not in {".git", "__pycache__"}]
        for filename in filenames:
            yield Path(dirpath) / filename


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_text_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.stem}_",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _print_export_result(result: SyncResult) -> None:
    if result.ok:
        print(f"Exported Hermes sync profile to {result.repo}")
    else:
        print(f"Export failed for {result.repo}")
    if result.files_written:
        print("Files written:")
        for path in result.files_written:
            print(f"  {path}")
    _print_warnings_errors(result)


def _print_plan_result(result: SyncResult, *, dry_run: bool) -> None:
    label = "Import dry-run plan" if dry_run else "Import plan"
    print(label + ":")
    printable = _public_plan(result)
    print(json.dumps(printable, indent=2, sort_keys=True))
    if result.ok and not dry_run:
        print(f"Applied {len(result.files_written)} file changes.")


def _print_doctor_result(result: SyncResult) -> None:
    if result.ok:
        print(f"Sync repo OK: {result.repo}")
    else:
        print(f"Sync repo invalid: {result.repo}")
    _print_warnings_errors(result)


def _print_git_result(label: str, result: SyncResult) -> None:
    print(label + ":")
    public = {
        "ok": result.ok,
        "repo": str(result.repo),
        "files_written": result.files_written,
        "operations": [
            {
                key: _redact_url_credentials(value)
                for key, value in op.items()
                if not key.startswith("_") and value is not None
            }
            for op in result.plan
        ],
        "details": result.details,
        "warnings": [_redact_url_credentials(warning) for warning in result.warnings],
        "errors": [_redact_url_credentials(error) for error in result.errors],
    }
    print(json.dumps(public, indent=2, sort_keys=True))
    _print_warnings_errors(result)


def _print_warnings_errors(result: SyncResult) -> None:
    if result.warnings:
        print("Warnings:")
        for warning in result.warnings:
            print(f"  {_redact_url_credentials(warning)}")
    if result.errors:
        print("Errors:", file=sys.stderr)
        for error in result.errors:
            print(f"  {_redact_url_credentials(error)}", file=sys.stderr)


def _public_plan(result: SyncResult) -> dict[str, Any]:
    operations = []
    for op in result.plan:
        operations.append(
            {
                key: value
                for key, value in op.items()
                if not key.startswith("_") and value is not None
            }
        )
    return {
        "ok": result.ok,
        "repo": str(result.repo),
        "operations": operations,
        "warnings": result.warnings,
        "errors": result.errors,
    }
