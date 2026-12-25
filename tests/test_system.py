from unittest.mock import patch

from sentinel.checks.system import (
    check_reboot_required,
    evaluate_apparmor_status,
    evaluate_apt_periodic_config,
    evaluate_journald_status,
)
from sentinel.models import Status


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


def test_apparmor_loaded_with_enforcing_profiles():
    output = (
        "apparmor module is loaded.\n"
        "239 profiles are loaded.\n"
        "161 profiles are in enforce mode.\n"
        "3 profiles are in complain mode."
    )

    status, message, evidence = evaluate_apparmor_status(output)

    assert status == Status.PASS
    assert "161 enforcing profile(s)" in message


def test_apparmor_module_not_loaded():
    output = (
        "apparmor module is not loaded.\n"
        "0 profiles are loaded."
    )

    status, message, evidence = evaluate_apparmor_status(output)

    assert status == Status.FAIL
    assert message == "AppArmor module is not loaded"


def test_apparmor_no_enforcing_profiles():
    output = (
        "apparmor module is loaded.\n"
        "10 profiles are loaded.\n"
        "0 profiles are in enforce mode."
    )

    status, message, evidence = evaluate_apparmor_status(output)

    assert status == Status.FAIL
    assert message == "No AppArmor profiles are in enforce mode"


def test_apparmor_missing_enforcing_count():
    output = (
        "apparmor module is loaded.\n"
        "10 profiles are loaded."
    )

    status, message, evidence = evaluate_apparmor_status(output)

    assert status == Status.ERROR
    assert message == "Unable to determine enforcing profile count"


def test_journald_active():
    status, message, evidence = evaluate_journald_status("active")
    assert status == Status.PASS
    assert message == "systemd-journald is active"


def test_journald_inactive():
    status, message, evidence = evaluate_journald_status("inactive")
    assert status == Status.FAIL
    assert message == "systemd-journald is inactive"


def test_journald_failed():
    status, message, evidence = evaluate_journald_status("failed")
    assert status == Status.FAIL
    assert message == "systemd-journald is failed"


def test_journald_unexpected_output():
    status, message, evidence = evaluate_journald_status("unknown")
    assert status == Status.ERROR
    assert message == "Unable to determine systemd-journald service state"