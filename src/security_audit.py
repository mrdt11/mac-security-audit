#!/usr/bin/env python3

import argparse
import subprocess
import sys
from datetime import datetime
from pathlib import Path

VERSION = "1.0.0"


def run_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=15
        )
        return result.stdout.strip() or result.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as error:
        return f"Could not run command: {error}"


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
        return 2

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
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
