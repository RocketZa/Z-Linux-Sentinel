import os
import shutil
import subprocess
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path


def is_root() -> bool:
    return os.geteuid() == 0


def run_command(
    command: Sequence[str],
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    if not command:
        raise ValueError("Command cannot be empty.")

    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )


def backup_file(file_path: str | Path) -> Path:
    source = Path(file_path)

    if not source.is_file():
        raise FileNotFoundError(f"File not found: {source}")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_path = source.with_name(
        f"{source.name}.{timestamp}.bak"
    )

    if backup_path.exists():
        raise FileExistsError(f"Backup already exists: {backup_path}")

    shutil.copy2(source, backup_path)

    return backup_path