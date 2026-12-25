
from pathlib import Path

import yaml

from sentinel.registry import REGISTRY

DEFAULT_POLICY_PATH = Path(__file__).parent / "default_policy.yaml"


def load_policy(policy_path: str | Path = DEFAULT_POLICY_PATH) -> dict:
    policy_path = Path(policy_path)

    try:
        with policy_path.open("r", encoding="utf-8") as file:
            policy = yaml.safe_load(file)

    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Policy file not found: {policy_path}"
        ) from exc

    except yaml.YAMLError as exc:
        raise ValueError(
            f"Invalid YAML in policy file: {policy_path}"
        ) from exc

    if not isinstance(policy, dict):
        raise ValueError("Policy must contain a YAML mapping.")

    version = policy.get("version")
    if type(version) is not int or version != 1:
        raise ValueError("Unsupported or missing policy version. Expected version 1.")

    checks = policy.get("checks")

    if not isinstance(checks, dict):
        raise ValueError("Policy must contain a 'checks' mapping.")

    for check_id, config in checks.items():
        if check_id not in REGISTRY:
            raise ValueError(f"Unknown check ID in policy: {check_id}")

        if isinstance(config, bool):
            continue

        if not isinstance(config, dict):
            raise ValueError(
                f"Policy configuration for {check_id} must be a boolean or mapping."
            )

        if check_id == "USR-02":
            admin_groups = config.get("admin_groups")
            allowed_members = config.get("allowed_members")

            if not isinstance(admin_groups, list) or not all(
                isinstance(group, str) and group.strip()
                for group in admin_groups
            ):
                raise ValueError(
                    "USR-02 admin_groups must be a list of strings."
                )

            if not isinstance(allowed_members, list) or not all(
                isinstance(user, str) and user.strip()
                for user in allowed_members
            ):
                raise ValueError(
                    "USR-02 allowed_members must be a list of strings."
                )

    return policy
