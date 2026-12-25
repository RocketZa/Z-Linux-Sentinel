
import stat

import pytest

import sentinel.harden as harden_module
from sentinel.harden import (
    Remediation,
    apply_remediation,
    confirm_remediation,
    execute_remediation,
    preview_remediation,
)


def test_preview_remediation(capsys):
    remediation = Remediation(
        check_id="SSH-02",
        description="Disable SSH password authentication",
        target_file="/etc/ssh/sshd_config",
        proposed_content="PasswordAuthentication no",
    )

    preview_remediation(remediation)

    output = capsys.readouterr().out

    assert "SSH-02" in output
    assert "Disable SSH password authentication" in output
    assert "/etc/ssh/sshd_config" in output
    assert "PasswordAuthentication no" in output


def test_confirm_remediation_yes(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "y")

    assert confirm_remediation() is True


def test_confirm_remediation_no(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "n")

    assert confirm_remediation() is False


def test_confirm_remediation_default(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "")

    assert confirm_remediation() is False


def test_apply_remediation_creates_backup(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    target = tmp_path / "test_config.conf"
    target.write_text("Original configuration")
    target.chmod(0o640)
    original_stat = target.stat()

    remediation = Remediation(
        check_id="TEST-01",
        description="Update test configuration",
        target_file=str(target),
        proposed_content="Updated configuration",
    )

    backup = apply_remediation(remediation)

    assert backup.exists()
    assert backup.read_text() == "Original configuration"
    assert target.read_text() == "Updated configuration"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert target.stat().st_uid == original_stat.st_uid
    assert target.stat().st_gid == original_stat.st_gid


def test_execute_remediation_approved(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)
    monkeypatch.setattr(harden_module, "confirm_remediation", lambda: True)

    target = tmp_path / "test_config.conf"
    target.write_text("Original configuration")

    remediation = Remediation(
        check_id="TEST-01",
        description="Update test configuration",
        target_file=str(target),
        proposed_content="Updated configuration",
    )

    backup = execute_remediation(remediation)

    assert backup is not None
    assert backup.read_text() == "Original configuration"
    assert target.read_text() == "Updated configuration"


def test_execute_remediation_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "confirm_remediation", lambda: False)

    target = tmp_path / "test_config.conf"
    target.write_text("Original configuration")

    remediation = Remediation(
        check_id="TEST-01",
        description="Update test configuration",
        target_file=str(target),
        proposed_content="Updated configuration",
    )

    result = execute_remediation(remediation)

    assert result is None
    assert target.read_text() == "Original configuration"


def test_apply_remediation_requires_root(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: False)

    target = tmp_path / "test_config.conf"
    target.write_text("Original configuration")

    remediation = Remediation(
        check_id="TEST-01",
        description="Update test configuration",
        target_file=str(target),
        proposed_content="Updated configuration",
    )

    with pytest.raises(PermissionError):
        apply_remediation(remediation)


def test_apply_remediation_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    remediation = Remediation(
        check_id="TEST-01",
        description="Update test configuration",
        target_file=str(tmp_path / "missing.conf"),
        proposed_content="Updated configuration",
    )

    with pytest.raises(FileNotFoundError):
        apply_remediation(remediation)


def test_apply_remediation_replace_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    target = tmp_path / "test_config.conf"
    original_content = "Original configuration"
    target.write_text(original_content)

    remediation = Remediation(
        check_id="TEST-01",
        description="Update test configuration",
        target_file=str(target),
        proposed_content="Updated configuration",
    )

    def fail_replace(*args, **kwargs):
        raise OSError("Simulated replacement failure")

    monkeypatch.setattr(harden_module.os, "replace", fail_replace)

    with pytest.raises(OSError, match="Simulated replacement failure"):
        apply_remediation(remediation)

    assert target.read_text() == original_content
    assert len(list(tmp_path.glob("*.bak"))) == 1
    assert len(list(tmp_path.glob("tmp*"))) == 0


def test_apply_remediation_rejects_symlink(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    target = tmp_path / "actual.conf"
    target.write_text("Original configuration")

    symlink = tmp_path / "linked.conf"
    symlink.symlink_to(target)

    remediation = Remediation(
        check_id="TEST-01",
        description="Update test configuration",
        target_file=str(symlink),
        proposed_content="Updated configuration",
    )

    with pytest.raises(ValueError, match="Symbolic links are not allowed"):
        apply_remediation(remediation)

    assert target.read_text() == "Original configuration"


def test_apply_remediation_rejects_symlink(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    original = tmp_path / "original.conf"
    original.write_text("Original configuration")

    symlink = tmp_path / "linked.conf"
    symlink.symlink_to(original)

    remediation = Remediation(
        check_id="TEST-01",
        description="Attempt to modify symlink",
        target_file=str(symlink),
        proposed_content="Modified configuration",
    )

    with pytest.raises(ValueError, match="Symbolic links"):
        apply_remediation(remediation)

    assert original.read_text() == "Original configuration"
    assert symlink.is_symlink()
    assert len(list(tmp_path.glob("*.bak"))) == 0


def test_create_remediation_file(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    chown_calls = []

    def mock_chown(path, uid, gid):
        chown_calls.append((uid, gid))

    monkeypatch.setattr(harden_module.os, "chown", mock_chown)

    target = tmp_path / "sentinel-test.conf"

    remediation = Remediation(
        check_id="TEST-01",
        description="Create test configuration",
        target_file=str(target),
        proposed_content="PasswordAuthentication no\n",
    )

    result = harden_module.create_remediation_file(remediation)

    assert result == target
    assert target.exists()
    assert target.read_text() == "PasswordAuthentication no\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert chown_calls == [(0, 0)]


def test_create_remediation_file_rejects_existing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    target = tmp_path / "existing.conf"
    target.write_text("Original configuration")

    remediation = Remediation(
        check_id="TEST-01",
        description="Attempt overwrite",
        target_file=str(target),
        proposed_content="Modified configuration",
    )

    with pytest.raises(FileExistsError):
        harden_module.create_remediation_file(remediation)

    assert target.read_text() == "Original configuration"


def test_create_remediation_file_requires_root(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: False)

    remediation = Remediation(
        check_id="TEST-01",
        description="Create configuration",
        target_file=str(tmp_path / "test.conf"),
        proposed_content="Test",
    )

    with pytest.raises(PermissionError):
        harden_module.create_remediation_file(remediation)


def test_create_remediation_file_missing_parent(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    remediation = Remediation(
        check_id="TEST-01",
        description="Create configuration",
        target_file=str(tmp_path / "missing" / "test.conf"),
        proposed_content="Test",
    )

    with pytest.raises(FileNotFoundError):
        harden_module.create_remediation_file(remediation)


def test_create_remediation_file_rejects_symlink(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)

    original = tmp_path / "original.conf"
    original.write_text("Original configuration")

    symlink = tmp_path / "linked.conf"
    symlink.symlink_to(original)

    remediation = Remediation(
        check_id="TEST-01",
        description="Attempt to overwrite symlink",
        target_file=str(symlink),
        proposed_content="Modified configuration",
    )

    with pytest.raises(FileExistsError):
        harden_module.create_remediation_file(remediation)

    assert original.read_text() == "Original configuration"
    assert symlink.is_symlink()


def test_validate_sshd_config_success(tmp_path, monkeypatch):
    config = tmp_path / "sshd_config"
    config.write_text("PasswordAuthentication no\n")

    calls = []

    def mock_run(*args, **kwargs):
        calls.append(args[0])

        if "-t" in args[0]:
            return harden_module.subprocess.CompletedProcess(
                args=args[0],
                returncode=0,
                stdout="",
                stderr="",
            )

        return harden_module.subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout="passwordauthentication no\n",
            stderr="",
        )

    monkeypatch.setattr(harden_module.subprocess, "run", mock_run)

    harden_module.validate_sshd_config(config)

    assert len(calls) == 2
    assert "-t" in calls[0]
    assert "-T" in calls[1]

    monkeypatch.setattr(harden_module.subprocess, "run", mock_run)

    harden_module.validate_sshd_config(config)


def test_validate_sshd_config_failure(tmp_path, monkeypatch):
    config = tmp_path / "sshd_config"
    config.write_text("InvalidDirective yes\n")

    def mock_run(*args, **kwargs):
        return harden_module.subprocess.CompletedProcess(
            args=args[0],
            returncode=1,
            stdout="",
            stderr="Bad configuration option",
        )

    monkeypatch.setattr(harden_module.subprocess, "run", mock_run)

    with pytest.raises(ValueError, match="Bad configuration option"):
        harden_module.validate_sshd_config(config)


def test_create_remediation_file_validator_success(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)
    monkeypatch.setattr(harden_module.os, "chown", lambda *args: None)

    target = tmp_path / "validated.conf"

    remediation = Remediation(
        check_id="TEST-01",
        description="Create validated configuration",
        target_file=str(target),
        proposed_content="PasswordAuthentication no\n",
    )

    validated_paths = []

    def validator(path):
        validated_paths.append(path)
        assert path.exists()
        assert path.read_text() == "PasswordAuthentication no\n"

    result = harden_module.create_remediation_file(
        remediation,
        validator=validator,
    )

    assert result == target
    assert target.exists()
    assert len(validated_paths) == 1


def test_create_remediation_file_validator_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(harden_module, "is_root", lambda: True)
    monkeypatch.setattr(harden_module.os, "chown", lambda *args: None)

    target = tmp_path / "invalid.conf"

    remediation = Remediation(
        check_id="TEST-01",
        description="Create invalid configuration",
        target_file=str(target),
        proposed_content="InvalidDirective yes\n",
    )

    def validator(path):
        raise ValueError("Configuration validation failed")

    with pytest.raises(ValueError, match="Configuration validation failed"):
        harden_module.create_remediation_file(
            remediation,
            validator=validator,
        )

    assert not target.exists()
    assert len(list(tmp_path.glob("tmp*"))) == 0


def test_validate_sshd_config_rejects_password_authentication_enabled(
    tmp_path, monkeypatch
):
    config = tmp_path / "sshd_config"
    config.write_text("PasswordAuthentication yes\n")

    def mock_run(*args, **kwargs):
        return harden_module.subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout=(
                "passwordauthentication yes\n"
                if "-T" in args[0]
                else ""
            ),
            stderr="",
        )

    monkeypatch.setattr(harden_module.subprocess, "run", mock_run)

    with pytest.raises(
        ValueError,
        match="PasswordAuthentication is not effectively disabled",
    ):
        harden_module.validate_sshd_config(config)

def test_remediate_ssh_password_authentication(tmp_path, monkeypatch):
    target = tmp_path / "00-sentinel-hardening.conf"
    calls = {}

    def mock_create_remediation_file(remediation, validator=None):
        calls["remediation"] = remediation
        calls["validator"] = validator
        return target

    monkeypatch.setattr(
        harden_module,
        "create_remediation_file",
        mock_create_remediation_file,
    )

    result = harden_module.remediate_ssh_password_authentication()

    assert result == target
    assert calls["remediation"].check_id == "SSH-02"
    assert calls["remediation"].target_file == (
        "/etc/ssh/sshd_config.d/00-sentinel-hardening.conf"
    )
    assert calls["remediation"].proposed_content == (
        "PasswordAuthentication no\n"
    )
    assert calls["validator"] is harden_module.validate_sshd_config

def test_execute_ssh_remediation_rejected(monkeypatch):
    monkeypatch.setattr(
        harden_module,
        "confirm_remediation",
        lambda: False,
    )

    def unexpected_call():
        pytest.fail("Remediation should not execute after cancellation")

    monkeypatch.setattr(
        harden_module,
        "remediate_ssh_password_authentication",
        unexpected_call,
    )

    result = harden_module.execute_ssh_password_authentication_remediation()

    assert result is None


def test_execute_ssh_remediation_approved(monkeypatch, tmp_path):
    target = tmp_path / "00-sentinel-hardening.conf"

    monkeypatch.setattr(
        harden_module,
        "confirm_remediation",
        lambda: True,
    )
    monkeypatch.setattr(
        harden_module,
        "remediate_ssh_password_authentication",
        lambda: target,
    )

    result = harden_module.execute_ssh_password_authentication_remediation()

    assert result == target