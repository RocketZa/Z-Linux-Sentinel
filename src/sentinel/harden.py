
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sentinel.utils import backup_file, is_root


@dataclass
class Remediation:
    check_id: str
    description: str
    target_file: str
    proposed_content: str


def preview_remediation(remediation: Remediation) -> None:
    print("\n========== REMEDIATION PREVIEW ==========")
    print(f"Check:       {remediation.check_id}")
    print(f"Description: {remediation.description}")
    print(f"Target file: {remediation.target_file}")
    print("\nProposed content:")
    print("-----------------------------------------")
    print(remediation.proposed_content)
    print("=========================================")


def confirm_remediation() -> bool:
    response = input("\nApply this remediation? [y/N]: ").strip().lower()
    return response == "y"


def apply_remediation(remediation: Remediation) -> Path:
    if not is_root():
        raise PermissionError(
            "Root privileges are required to apply remediation."
        )

    target = Path(remediation.target_file)

    if target.is_symlink():
        raise ValueError(f"Symbolic links are not allowed: {target}")

    if not target.is_file():
        raise FileNotFoundError(f"Target file not found: {target}")

    backup = backup_file(target)
    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(remediation.proposed_content)
            temp_file.flush()
            os.fsync(temp_file.fileno())

        original_stat = target.stat()

        os.chown(temp_path, original_stat.st_uid, original_stat.st_gid)
        shutil.copystat(target, temp_path)

        os.replace(temp_path, target)

    except OSError:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return backup


def validate_sshd_config(config_path: str | Path) -> None:
    main_config = Path("/etc/ssh/sshd_config")
    original_config = main_config.read_text(encoding="utf-8")

    include_directive = "Include /etc/ssh/sshd_config.d/*.conf"

    if original_config.count(include_directive) != 1:
        raise ValueError(
            "Expected exactly one SSH drop-in Include directive."
        )

    with tempfile.TemporaryDirectory(prefix="sentinel-ssh-") as temp:
        stage = Path(temp)
        staged_config = stage / "sshd_config"
        staged_dropins = stage / "sshd_config.d"

        staged_dropins.mkdir()

        staged_config.write_text(
            original_config.replace(
                include_directive,
                f"""Include {staged_dropins}/*.conf
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key""",
            ),
            encoding="utf-8",
        )

        candidate = Path(config_path)

        if not candidate.is_file():
            raise FileNotFoundError(
                f"SSH configuration candidate not found: {candidate}"
            )

        staged_candidate = (
            staged_dropins / "00-sentinel-hardening.conf"
        )
        shutil.copyfile(candidate, staged_candidate)

        syntax_result = subprocess.run(
            ["/usr/sbin/sshd", "-t", "-f", str(staged_config)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        if syntax_result.returncode != 0:
            raise ValueError(
                f"Invalid SSH configuration: {syntax_result.stderr.strip()}"
            )

        effective_result = subprocess.run(
            ["/usr/sbin/sshd", "-T", "-f", str(staged_config)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        if effective_result.returncode != 0:
            raise ValueError(
                f"Could not evaluate SSH configuration: "
                f"{effective_result.stderr.strip()}"
            )

        password_authentication = next(
            (
                line.split(maxsplit=1)[1]
                for line in effective_result.stdout.splitlines()
                if line.startswith("passwordauthentication ")
            ),
            None,
        )

        if password_authentication != "no":
            raise ValueError(
                "SSH validation failed: PasswordAuthentication "
                "is not effectively disabled."
            )


def create_remediation_file(
    remediation: Remediation,
    validator: Callable[[Path], None] | None = None,
) -> Path:
    if not is_root():
        raise PermissionError(
            "Root privileges are required to create remediation files."
        )

    target = Path(remediation.target_file)

    if target.exists() or target.is_symlink():
        raise FileExistsError(f"Target already exists: {target}")

    if not target.parent.is_dir():
        raise FileNotFoundError(
            f"Parent directory not found: {target.parent}"
        )

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(remediation.proposed_content)
            temp_file.flush()
            os.fsync(temp_file.fileno())

        os.chmod(temp_path, 0o644)
        os.chown(temp_path, 0, 0)

        if validator is not None:
            validator(temp_path)

        os.link(temp_path, target)
        temp_path.unlink()

    except OSError:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    except ValueError:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return target


def remediate_ssh_password_authentication() -> Path:
    remediation = Remediation(
        check_id="SSH-02",
        description="Disable SSH password authentication",
        target_file="/etc/ssh/sshd_config.d/00-sentinel-hardening.conf",
        proposed_content="PasswordAuthentication no\n",
    )

    return create_remediation_file(
        remediation,
        validator=validate_sshd_config,
    )

def execute_ssh_password_authentication_remediation() -> Path | None:
    remediation = Remediation(
        check_id="SSH-02",
        description="Disable SSH password authentication",
        target_file="/etc/ssh/sshd_config.d/00-sentinel-hardening.conf",
        proposed_content="PasswordAuthentication no\n",
    )

    preview_remediation(remediation)

    if not confirm_remediation():
        print("Remediation cancelled.")
        return None

    return remediate_ssh_password_authentication()


def execute_remediation(remediation: Remediation) -> Path | None:
    preview_remediation(remediation)

    if not confirm_remediation():
        print("Remediation cancelled.")
        return None

    return apply_remediation(remediation)
