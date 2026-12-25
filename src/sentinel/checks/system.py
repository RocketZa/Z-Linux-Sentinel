import subprocess
from pathlib import Path

from sentinel.models import CheckResult, Severity, Status
from sentinel.registry import check


def is_unattended_upgrades_installed() -> bool:
    result = subprocess.run(
        ["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip() == "install ok installed"


def get_apt_periodic_config() -> str:
    result = subprocess.run(
        ["apt-config", "dump"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout

def evaluate_apt_periodic_config(output: str) -> tuple[Status, str, list[str]]:
    """Evaluate automatic package-list updates and unattended upgrades."""

    settings = {
        "APT::Periodic::Update-Package-Lists": None,
        "APT::Periodic::Unattended-Upgrade": None,
    }

    for line in output.splitlines():
        for key in settings:
            if line.startswith(key):
                value = line.split('"')[1] if '"' in line else None
                settings[key] = value

    if None in settings.values():
        missing = [
            key for key, value in settings.items()
            if value is None
        ]
        return (
            Status.ERROR,
            "Unable to determine automatic update configuration",
            [f"Missing setting: {key}" for key in missing],
        )

    evidence = [
        f"{key} = {value}"
        for key, value in settings.items()
    ]

    if any(value != "1" for value in settings.values()):
        return (
            Status.FAIL,
            "Automatic security updates are not fully enabled",
            evidence,
        )

    return (
        Status.PASS,
        "Automatic package-list updates and unattended upgrades are enabled",
        evidence,
    )


@check(
    check_id="SYS-01",
    title="Automatic security updates",
    module="System Security",
    severity=Severity.HIGH,
    requires_root=True,
    remediation=(
        "Install unattended-upgrades and enable periodic package-list "
        "updates and automatic unattended upgrades."
    ),
)
def check_automatic_updates(cfg=None) -> CheckResult:
    """Audit automatic security update configuration."""

    try:
        installed = is_unattended_upgrades_installed()

        if not installed:
            return CheckResult(
                check_id="SYS-01",
                title="Automatic security updates",
                module="System Security",
                severity=Severity.HIGH,
                status=Status.FAIL,
                message="unattended-upgrades is not installed",
                evidence=["Package is missing or not fully installed"],
            )

        output = get_apt_periodic_config()

    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        error = getattr(exc, "stderr", None)
        message = error.strip() if error else str(exc)

        return CheckResult(
            check_id="SYS-01",
            title="Automatic security updates",
            module="System Security",
            severity=Severity.HIGH,
            status=Status.ERROR,
            message="Unable to inspect automatic update configuration",
            evidence=[message],
        )

    status, message, evidence = evaluate_apt_periodic_config(output)

    return CheckResult(
        check_id="SYS-01",
        title="Automatic security updates",
        module="System Security",
        severity=Severity.HIGH,
        status=status,
        message=message,
        evidence=["unattended-upgrades is installed", *evidence],
    )


def is_reboot_required() -> bool:
    """Check whether Ubuntu has marked a reboot as required."""
    return Path("/var/run/reboot-required").exists()


@check(
    check_id="SYS-02",
    title="Pending system reboot",
    module="System Security",
    severity=Severity.MEDIUM,
    requires_root=False,
    remediation=(
        "Schedule a system reboot to complete pending updates or "
        "system changes."
    ),
)
def check_reboot_required(cfg=None) -> CheckResult:
    """Check whether the system requires a reboot."""

    try:
        reboot_required = is_reboot_required()

    except OSError as exc:
        return CheckResult(
            check_id="SYS-02",
            title="Pending system reboot",
            module="System Security",
            severity=Severity.MEDIUM,
            status=Status.ERROR,
            message="Unable to inspect reboot-required status",
            evidence=[str(exc)],
        )

    if reboot_required:
        return CheckResult(
            check_id="SYS-02",
            title="Pending system reboot",
            module="System Security",
            severity=Severity.MEDIUM,
            status=Status.WARN,
            message="System reboot is required",
            evidence=["/var/run/reboot-required exists"],
        )

    return CheckResult(
        check_id="SYS-02",
        title="Pending system reboot",
        module="System Security",
        severity=Severity.MEDIUM,
        status=Status.PASS,
        message="No pending system reboot detected",
        evidence=["/var/run/reboot-required does not exist"],
    )



@check(
    check_id="SEC-02",
    title="System logging service",
    module="System Security",
    severity=Severity.HIGH,
    requires_root=False,
    remediation="Ensure systemd-journald is enabled and active.",
)
def check_journald(cfg=None) -> CheckResult:
    try:
        output = get_journald_status()
    except subprocess.CalledProcessError as exc:
        return CheckResult(
            check_id="SEC-02",
            title="System logging service",
            module="System Security",
            severity=Severity.HIGH,
            status=Status.ERROR,
            message="Failed to retrieve systemd-journald status",
            evidence=[str(exc)],
        )
    except FileNotFoundError:
        return CheckResult(
            check_id="SEC-02",
            title="System logging service",
            module="System Security",
            severity=Severity.HIGH,
            status=Status.ERROR,
            message="systemctl command not found",
        )

    status, message, evidence = evaluate_journald_status(output)

    return CheckResult(
        check_id="SEC-02",
        title="System logging service",
        module="System Security",
        severity=Severity.HIGH,
        status=status,
        message=message,
        evidence=evidence,
    )

@check(
    check_id="SEC-01",
    title="AppArmor enforcement",
    module="System Security",
    severity=Severity.HIGH,
    requires_root=True,
    remediation="Enable AppArmor and ensure security profiles are loaded in enforce mode.",
)

def check_apparmor(cfg=None) -> CheckResult:
    try:
        output = get_apparmor_status()
    except subprocess.CalledProcessError as exc:
        return CheckResult(
            check_id="SEC-01",
            title="AppArmor enforcement",
            module="System Security",
            severity=Severity.HIGH,
            status=Status.ERROR,
            message="Failed to retrieve AppArmor status",
            evidence=[str(exc)],
        )
    except FileNotFoundError:
        return CheckResult(
            check_id="SEC-01",
            title="AppArmor enforcement",
            module="System Security",
            severity=Severity.HIGH,
            status=Status.ERROR,
            message="aa-status command not found",
        )

    status, message, evidence = evaluate_apparmor_status(output)

    return CheckResult(
        check_id="SEC-01",
        title="AppArmor enforcement",
        module="System Security",
        severity=Severity.HIGH,
        status=status,
        message=message,
        evidence=evidence,
    )


def get_apparmor_status() -> str:
    """Retrieve AppArmor status information."""
    result = subprocess.run(
        ["aa-status"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def evaluate_apparmor_status(output: str) -> tuple[Status, str, list[str]]:
    """Evaluate AppArmor module and enforcing profile status."""

    lines = [line.strip() for line in output.splitlines() if line.strip()]

    module_loaded = any(
        line.lower() == "apparmor module is loaded."
        for line in lines
    )

    enforcing_line = next(
        (line for line in lines if "profiles are in enforce mode." in line),
        None,
    )

    if not module_loaded:
        return (
            Status.FAIL,
            "AppArmor module is not loaded",
            [],
        )

    if enforcing_line is None:
        return (
            Status.ERROR,
            "Unable to determine enforcing profile count",
            [],
        )

    try:
        enforcing_count = int(enforcing_line.split()[0])
    except (ValueError, IndexError):
        return (
            Status.ERROR,
            "Unable to parse enforcing profile count",
            [enforcing_line],
        )

    evidence = [
        "AppArmor module is loaded",
        enforcing_line,
    ]

    if enforcing_count == 0:
        return (
            Status.FAIL,
            "No AppArmor profiles are in enforce mode",
            evidence,
        )

    return (
        Status.PASS,
        f"AppArmor is loaded with {enforcing_count} enforcing profile(s)",
        evidence,
    )


def get_journald_status() -> str:
    """Retrieve systemd-journald service status."""
    result = subprocess.run(
        ["systemctl", "is-active", "systemd-journald"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def evaluate_journald_status(output: str) -> tuple[Status, str, list[str]]:
    """Evaluate whether systemd-journald is active."""

    status = output.strip().lower()

    if status == "active":
        return (
            Status.PASS,
            "systemd-journald is active",
            ["Service state: active"],
        )

    if status in {"inactive", "failed"}:
        return (
            Status.FAIL,
            f"systemd-journald is {status}",
            [f"Service state: {status}"],
        )

    return (
        Status.ERROR,
        "Unable to determine systemd-journald service state",
        [f"Service output: {output}"],
    )