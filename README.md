# Mac Security Audit

A Python-based security auditing tool for macOS.

## 1. Purpose and goal

This tool checks three important macOS security features:

- Firewall
- FileVault
- System Integrity Protection (SIP)

It generates a readable security report.

## 2. Flowchart

Start → Check operating system → Check Firewall → Check FileVault → Check SIP → Generate report → Save report → End.

## 3. System requirements and installation

Requirements:
- macOS
- Python 3
- No external Python packages required

Clone the repository:

    git clone https://github.com/mrdt11/mac-security-audit.git
    cd mac-security-audit

Run the script:

    python3 src/security_audit.py

Default report location: reports/security-audit.txt

## 4. Flags and options

| Flag | Description |
|---|---|
| --help | Shows available options |
| --version | Displays the script version |
| --output PATH | Selects where the report is saved |

Examples:

    python3 src/security_audit.py --help
    python3 src/security_audit.py --version
    python3 src/security_audit.py --output reports/my-report.txt

## 5. Testing

Run automated tests:

    python3 -m unittest discover -s tests -v

Four automated tests currently cover Firewall, FileVault, SIP and command timeout handling.

## 6. Example output

    MAC SECURITY AUDIT
    [PASS] Firewall: Firewall is enabled
    [WARNING] FileVault: FileVault is disabled
    [PASS] SIP: System Integrity Protection is enabled

A screenshot of the script running will be added here.

## 7. Limitations

This tool is designed specifically for macOS.

It only checks security settings and does not change them.

It is a basic audit tool, not a complete security scanner.
