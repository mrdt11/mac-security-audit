#!/usr/bin/env python3

import argparse
import subprocess
import shutil
import sys
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"

EXIT_OK = 0
EXIT_CHECK_ISSUES = 1
EXIT_EXECUTION_ERROR = 2


def check_python_version():
    if sys.version_info < (3, 9):
        print("Error: Python 3.9 or newer is required.")
        return False
    return True

def check_dependencies():
    required_commands = [
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        "fdesetup",
        "csrutil",
        "sw_vers"
    ]

    missing = []

    for command in required_commands:
        if command.startswith("/"):
            exists = Path(command).exists()
        else:
            exists = shutil.which(command) is not None

        if not exists:
            missing.append(command)

    if missing:
        print("Error: Missing required system commands:")
        for command in missing:
            print(f"- {command}")
        return False

    return True

def run_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            return f"Command failed: {result.stderr.strip()}"

        return result.stdout.strip()

    except FileNotFoundError:
        return f"Command not found: {command[0]}"
    except subprocess.TimeoutExpired:
        return f"Command timed out: {command[0]}"

def check_firewall():
    result = run_command([
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        "--getglobalstate"
    ])

    if "enabled" in result.lower():
        return "PASS", "Firewall is enabled"
    if "disabled" in result.lower():
        return "WARNING", "Firewall is disabled"
    return "UNKNOWN", result


def check_filevault():
    result = run_command(["fdesetup", "status"])

    if "filevault is on" in result.lower():
        return "PASS", "FileVault is enabled"
    if "filevault is off" in result.lower():
        return "WARNING", "FileVault is disabled"
    return "UNKNOWN", result


def check_sip():
    result = run_command(["csrutil", "status"])

    if "enabled" in result.lower():
        return "PASS", "System Integrity Protection is enabled"
    if "disabled" in result.lower():
        return "WARNING", "System Integrity Protection is disabled"
    return "UNKNOWN", result


def get_exit_code(checks):
    """Return an issue exit code if any check is WARNING or UNKNOWN."""
    for _, (status, _) in checks:
        if status in ("WARNING", "UNKNOWN"):
            return EXIT_CHECK_ISSUES
    return EXIT_OK


def main():
    parser = argparse.ArgumentParser(
        description="Basic macOS security audit tool."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"Mac Security Audit {VERSION}"
    )
    parser.add_argument(
        "--output",
        default="reports/security-audit.txt",
        help="Path for the audit report"
    )

    args = parser.parse_args()

    if sys.platform != "darwin":
        print("Error: This script only supports macOS.")
        return EXIT_EXECUTION_ERROR

    if not check_python_version():
        return EXIT_EXECUTION_ERROR

    if not check_dependencies():
        return EXIT_EXECUTION_ERROR

    checks = [
        ("Firewall", check_firewall()),
        ("FileVault", check_filevault()),
        ("SIP", check_sip())
    ]

    report = [
        "MAC SECURITY AUDIT",
        f"Date: {datetime.now().isoformat(timespec='seconds')}",
        f"macOS version: {run_command(['sw_vers', '-productVersion'])}",
        ""
    ]

    for name, (status, message) in checks:
        report.append(f"[{status}] {name}: {message}")

    report_text = "\n".join(report)
    print(report_text)

    try:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report_text + "\n", encoding="utf-8")
        print(f"\nReport saved to: {output_path}")
    except OSError as error:
        print(f"Error: Could not save report: {error}")
        return EXIT_EXECUTION_ERROR

    return get_exit_code(checks)


if __name__ == "__main__":
    sys.exit(main())
