from sentinel.checks.system import evaluate_apt_periodic_config, check_reboot_required
from sentinel.models import Status
from unittest.mock import patch


def test_apt_periodic_both_enabled():
    output = (
        'APT::Periodic::Update-Package-Lists "1";\n'
        'APT::Periodic::Unattended-Upgrade "1";'
    )

    status, message, evidence = evaluate_apt_periodic_config(output)

    assert status == Status.PASS


def test_apt_periodic_updates_disabled():
    output = (
        'APT::Periodic::Update-Package-Lists "0";\n'
        'APT::Periodic::Unattended-Upgrade "1";'
    )

    status, message, evidence = evaluate_apt_periodic_config(output)

    assert status == Status.FAIL


def test_apt_periodic_unattended_upgrades_disabled():
    output = (
        'APT::Periodic::Update-Package-Lists "1";\n'
        'APT::Periodic::Unattended-Upgrade "0";'
    )

    status, message, evidence = evaluate_apt_periodic_config(output)

    assert status == Status.FAIL


def test_apt_periodic_missing_setting():
    output = 'APT::Periodic::Update-Package-Lists "1";'

    status, message, evidence = evaluate_apt_periodic_config(output)

    assert status == Status.ERROR


def test_reboot_required_returns_pass_when_marker_missing():
    with patch(
        "sentinel.checks.system.is_reboot_required",
        return_value=False,
    ):
        result = check_reboot_required()

    assert result.status == Status.PASS
    assert result.message == "No pending system reboot detected"


def test_reboot_required_returns_warn_when_marker_exists():
    with patch(
        "sentinel.checks.system.is_reboot_required",
        return_value=True,
    ):
        result = check_reboot_required()

    assert result.status == Status.WARN
    assert result.message == "System reboot is required"