import subprocess
from sentinel.models import CheckResult, Status, Severity
from sentinel.registry import check
from pathlib import Path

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