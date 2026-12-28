# Z-Linux-Sentinel

A lightweight Python CLI that audits an Ubuntu system against a YAML security policy and applies safe, validated hardening.

Sentinel runs 15 read-only security checks across users, files, SSH, networking, maintenance and security controls, prints a readable terminal report, and can export the same results as JSON for other tools (for example a SIEM). Auditing never changes the system; hardening is a separate command that previews every change and asks before applying it.

## Features

- **15 security checks** in six modules, each with a stable ID (`USR-01`, `SSH-02`, …)
- **Policy-driven**: allow-lists and toggles live in YAML, so you tune the baseline without touching code
- **Two report formats**: a terminal summary for people, JSON for scripts and pipelines
- **Safe by design**: checks only read; checks that need root are reported as `SKIP` instead of failing when run without `sudo`
- **Guarded hardening**: preview, confirmation, a drop-in config file instead of editing the main file, and `sshd -t` validation before anything is written
- **Script-friendly exit codes** for CI or scheduled audits

## Requirements

- Ubuntu (developed and tested on Ubuntu in a VM; other distributions are not supported yet)
- Python 3.10 or newer
- `sudo` for the full audit and for hardening

## Installation

```bash
git clone https://github.com/RocketZa/Z-Linux-Sentinel.git
cd Z-Linux-Sentinel

python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

For development (adds pytest and ruff):

```bash
pip install -e ".[dev]"
```

## Usage

### Run an audit

```bash
sentinel audit
```

Several checks read root-only files (such as `/etc/sudoers` and `/etc/shadow`) or query root-only tools (such as `ufw`). Without root they are reported as `SKIP`. For a complete audit, run Sentinel with root using the venv's own command:

```bash
sudo .venv/bin/sentinel audit
```

### Save a JSON report

```bash
sudo .venv/bin/sentinel audit --json reports/audit.json
```

`reports/` is git-ignored. Audit output describes your system's accounts, open ports and binaries, so keep reports out of public repositories.

### Use a custom policy

```bash
sudo .venv/bin/sentinel audit --policy my_policy.yaml
```

### Apply hardening

```bash
sudo .venv/bin/sentinel harden SSH-02
```

## Security checks

| ID | Module | Check |
|---|---|---|
| USR-01 | User & Privilege | Only `root` has UID 0 |
| USR-02 | User & Privilege | Members of administrative groups (`sudo`, `admin`) are on the allow-list |
| USR-03 | User & Privilege | No unrestricted passwordless sudo rules (`NOPASSWD: ALL`) |
| FILE-01 | File & Directory | Critical files (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`) have safe permissions and ownership |
| FILE-02 | File & Directory | No unsafe world-writable files or directories in the scanned paths |
| FILE-03 | File & Directory | No unapproved SUID/SGID binaries |
| SSH-01 | SSH | Root login over SSH is disabled |
| SSH-02 | SSH | Password authentication is disabled (key-only login) |
| SSH-03 | SSH | The SSH configuration is valid |
| NET-01 | Network & Firewall | No unapproved services listening on network ports |
| NET-02 | Network & Firewall | UFW is active with a deny-by-default incoming policy |
| SYS-01 | System Maintenance | Automatic security updates are enabled |
| SYS-02 | System Maintenance | No reboot is pending after updates |
| SEC-01 | Security Controls & Logging | AppArmor is enabled and enforcing |
| SEC-02 | Security Controls & Logging | The system logging service is running |

### Result statuses

| Status | Meaning |
|---|---|
| `PASS` | Meets the policy |
| `FAIL` | Does not meet the policy; see the remediation line |
| `WARN` | Needs review but is not a clear failure |
| `SKIP` | Not run, for example disabled in the policy or requires root |
| `ERROR` | The check itself could not complete |

## Example output

Abridged output from a full audit of an Ubuntu VM:

```
========== SENTINEL LINUX AUDIT ==========

[PASS] USR-01 - Only root has UID 0
  Severity: high
  Message: Only root has UID 0

[FAIL] FILE-03 - Unapproved SUID/SGID binaries
  Severity: high
  Message: Found 21 unapproved SUID/SGID binaries
  Evidence: /usr/bin/umount: Unapproved SUID binary (mode=0o4755), /usr/bin/pkexec: Unapproved SUID binary (mode=0o4755), ...

[WARN] SSH-01 - SSH root login configuration
  Severity: high
  Message: SSH root login is restricted to non-password authentication
  Evidence: permitrootlogin=prohibit-password

[PASS] SSH-02 - SSH password authentication
  Severity: high
  Message: SSH password authentication is disabled
  Evidence: passwordauthentication=no

--------------- SUMMARY ----------------
Total checks: 15
Passed:       13
Failed:       1
Warnings:     1
Skipped:      0
Errors:       0
=========================================
```

The FILE-03 failure is expected on a stock Ubuntu install: standard binaries like `umount` and `pkexec` are SUID by default. Add the ones you trust to `FILE-03.allowed` in your policy.

## Policy

The built-in baseline is `src/sentinel/default_policy.yaml`. Each check is either turned on with `true`, turned off with `false`, or given settings:

```yaml
version: 1

checks:
  USR-01: true

  USR-02:
    admin_groups: [sudo, admin]
    allowed_members:
      - your-admin-user

  FILE-03:
    scan_paths: [/usr/bin, /usr/sbin, /usr/lib, /usr/local/bin]
    allowed:
      - /usr/bin/sudo
      - /usr/bin/passwd
      - /usr/bin/su
      - /usr/bin/mount

  NET-01:
    allowed_listeners: []

  SEC-02: false   # disable a check
```

Pass your own file with `--policy` to adjust allow-lists for a particular machine, for example to approve the SUID binaries and listening services you expect.

## Hardening

`sentinel harden SSH-02` disables SSH password authentication. It:

1. Shows the exact change and asks for confirmation.
2. Writes `PasswordAuthentication no` to a separate drop-in file, `/etc/ssh/sshd_config.d/00-sentinel-hardening.conf`, instead of editing `sshd_config`.
3. Validates the resulting configuration with `sshd -t` and refuses to write it if validation fails.
4. Refuses to follow symlinks at the target path.

**Before running it, make sure SSH key login works for your account.** Otherwise you can lock yourself out of a remote machine. The new setting takes effect when the SSH service reloads:

```bash
sudo systemctl reload ssh
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No checks failed |
| `1` | At least one check failed |
| `2` | A check errored, or a usage, permission or file error occurred |

This makes Sentinel usable in scripts, cron jobs and CI pipelines.

## Project structure

```
src/sentinel/
├── cli.py                 # Command-line entry point (audit, harden)
├── runner.py              # Runs enabled checks, handles root-only skips
├── registry.py            # Registers checks by ID
├── policy.py              # Loads and validates the YAML policy
├── report.py              # Terminal and JSON output
├── harden.py              # Remediations (the only code that changes the system)
├── models.py              # CheckResult, status and severity types
├── utils.py               # Safe command execution and file helpers
├── default_policy.yaml    # Built-in baseline
└── checks/
    ├── users.py           # USR-01 to USR-03
    ├── files.py           # FILE-01 to FILE-03
    ├── ssh.py             # SSH-01 to SSH-03
    ├── network.py         # NET-01 to NET-02
    └── system.py          # SYS-01, SYS-02, SEC-01, SEC-02
tests/                     # pytest suite
```

## Development

```bash
pip install -e ".[dev]"
pytest -v
ruff check .
```

## Roadmap

- More hardening actions (SSH root login, UFW defaults)
- Distribution detection, with support for Debian and RHEL-family systems (`firewalld`, SELinux, `dnf-automatic`)
- Mapping of each check to its CIS Benchmark control
- Integration with a Wazuh SIEM lab using the JSON report

## Disclaimer

Sentinel is a learning and auditing tool, not a replacement for a full security assessment. Run hardening only on systems you own or are authorized to manage, and test changes on a VM or snapshot first.

## Acknowledgements

Built and tested by me on my own Ubuntu VM. I used Claude as a learning
assistant for explaining Linux and Python concepts, reviewing project
setup and code, and drafting this README; the security checks, policy
design, hardening logic and tests were implemented and verified by me.

## License

MIT. See [LICENSE](LICENSE).
