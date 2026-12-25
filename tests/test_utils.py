from sentinel.utils import backup_file


def test_backup_file_creates_copy(tmp_path):
    source = tmp_path / "sshd_config"
    source.write_text("PermitRootLogin no\n")

    backup = backup_file(source)

    assert backup.exists()
    assert backup.read_text() == "PermitRootLogin no\n"
    assert backup != source

import pytest

from sentinel.utils import backup_file


def test_backup_file_creates_copy(tmp_path):
    source = tmp_path / "sshd_config"
    source.write_text("PermitRootLogin no\n")

    backup = backup_file(source)

    assert backup.exists()
    assert backup.read_text() == "PermitRootLogin no\n"
    assert backup != source


def test_backup_file_missing_source():
    with pytest.raises(FileNotFoundError):
        backup_file("/tmp/nonexistent-sentinel-config")

from sentinel.utils import run_command


def test_run_command_success():
    result = run_command(["echo", "Sentinel test"])

    assert result.returncode == 0
    assert result.stdout.strip() == "Sentinel test"
    assert result.stderr == ""


def test_run_command_failure():
    result = run_command(["false"])

    assert result.returncode != 0


import subprocess

from sentinel.utils import run_command


def test_run_command_timeout():
    with pytest.raises(subprocess.TimeoutExpired):
        run_command(["sleep", "5"], timeout=1)