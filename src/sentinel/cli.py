
import argparse
import sys

import sentinel.checks.files
import sentinel.checks.network
import sentinel.checks.ssh
import sentinel.checks.system
import sentinel.checks.users
from sentinel.harden import execute_ssh_password_authentication_remediation
from sentinel.report import print_terminal, write_json
from sentinel.runner import run_checks
from sentinel.utils import is_root


def main():
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Linux Security Auditing and Hardening Toolkit",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Audit command
    audit_parser = subparsers.add_parser(
        "audit",
        help="Run security checks",
    )

    audit_parser.add_argument(
        "--json",
        metavar="PATH",
        help="Save audit results as a JSON file",
    )

    audit_parser.add_argument(
        "--policy",
        metavar="PATH",
        help="Path to a custom YAML policy file",
    )

    # Harden command
    harden_parser = subparsers.add_parser(
        "harden",
        help="Apply security hardening remediations",
    )

    harden_parser.add_argument(
        "remediation",
        choices=["SSH-02"],
        help="Remediation to apply",
    )

    args = parser.parse_args()

    if args.command == "harden":
        if not is_root():
            print("Error: Root privileges are required.", file=sys.stderr)
            return 2

        try:
            created_file = execute_ssh_password_authentication_remediation()
        except (FileNotFoundError, ValueError, PermissionError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if created_file is None:
            return 0

        print(f"Remediation applied successfully: {args.remediation}")
        print(f"Configuration created: {created_file}")
        return 0

    if args.command == "audit":
        try:
            results = run_checks(policy_path=args.policy)
        except (FileNotFoundError, ValueError, PermissionError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        print_terminal(results)

        if args.json:
            try:
                write_json(results, args.json)
                print(f"JSON report saved to: {args.json}")
            except OSError as exc:
                print(f"Error writing JSON report: {exc}", file=sys.stderr)
                return 2

        if any(result.status.value == "ERROR" for result in results):
            return 2

        if any(result.status.value == "FAIL" for result in results):
            return 1

        return 0


if __name__ == "__main__":
    sys.exit(main())
