"""Tests for opt-in encrypted profile sync secrets."""

import stat
from pathlib import Path

from hermes_cli.sync import (
    doctor_sync_repo,
    export_profile_sync,
    import_profile_sync,
)


def test_export_does_not_include_env_without_explicit_opt_in(tmp_path):
    home = tmp_path / "home"
    repo = tmp_path / "sync-repo"
    home.mkdir()
    (home / ".env").write_text(
        "OPENAI_API_KEY=sk-live-secret-value-1234567890\n",
        encoding="utf-8",
    )

    result = export_profile_sync(repo, hermes_home=home, device_id="laptop")

    assert result.ok
    assert not (repo / "secrets" / ".env.age").exists()
    exported_text = "\n".join(
        path.read_text(encoding="utf-8", errors="ignore")
        for path in repo.rglob("*")
        if path.is_file()
    )
    assert "sk-live-secret-value" not in exported_text
    assert "OPENAI_API_KEY" not in exported_text
    assert doctor_sync_repo(repo).ok


def test_encrypted_env_export_import_round_trip_without_plaintext_leak(tmp_path, monkeypatch):
    home = tmp_path / "home"
    import_home = tmp_path / "import-home"
    repo = tmp_path / "sync-repo"
    home.mkdir()
    import_home.mkdir()
    secret_text = "OPENAI_API_KEY=sk-live-secret-value-1234567890\nCUSTOM_TOKEN=abc123\n"
    (home / ".env").write_text(secret_text, encoding="utf-8")
    monkeypatch.setenv("HERMES_SYNC_PASSPHRASE", "correct horse battery staple")

    exported = export_profile_sync(
        repo,
        hermes_home=home,
        device_id="laptop",
        include_secrets=True,
    )

    assert exported.ok
    encrypted_path = repo / "secrets" / ".env.age"
    assert encrypted_path.exists()
    encrypted_text = encrypted_path.read_text(encoding="utf-8")
    assert "sk-live-secret-value" not in encrypted_text
    assert "OPENAI_API_KEY" not in encrypted_text
    assert doctor_sync_repo(repo).ok

    dry_run = import_profile_sync(
        repo,
        hermes_home=import_home,
        device_id="laptop",
        include_secrets=True,
        dry_run=True,
    )

    assert dry_run.ok
    assert not (import_home / ".env").exists()
    assert any(op["target"] == ".env" for op in dry_run.plan)

    imported = import_profile_sync(
        repo,
        hermes_home=import_home,
        device_id="laptop",
        include_secrets=True,
    )

    assert imported.ok
    assert (import_home / ".env").read_text(encoding="utf-8") == secret_text
    assert stat.S_IMODE((import_home / ".env").stat().st_mode) == 0o600


def test_encrypted_env_requires_passphrase_and_rejects_wrong_passphrase(tmp_path, monkeypatch):
    home = tmp_path / "home"
    import_home = tmp_path / "import-home"
    repo = tmp_path / "sync-repo"
    home.mkdir()
    import_home.mkdir()
    (home / ".env").write_text(
        "OPENAI_API_KEY=sk-live-secret-value-1234567890\n",
        encoding="utf-8",
    )

    missing = export_profile_sync(
        repo,
        hermes_home=home,
        device_id="laptop",
        include_secrets=True,
    )

    assert not missing.ok
    assert not (repo / "secrets" / ".env.age").exists()
    assert any("requires passphrase" in error for error in missing.errors)

    monkeypatch.setenv("HERMES_SYNC_PASSPHRASE", "correct")
    assert export_profile_sync(
        repo,
        hermes_home=home,
        device_id="laptop",
        include_secrets=True,
    ).ok
    monkeypatch.setenv("HERMES_SYNC_PASSPHRASE", "wrong")

    imported = import_profile_sync(
        repo,
        hermes_home=import_home,
        device_id="laptop",
        include_secrets=True,
    )

    assert not imported.ok
    assert not (import_home / ".env").exists()
    assert any("could not be decrypted" in error for error in imported.errors)
