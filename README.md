# Mac Security Audit

A Python-based security auditing tool for macOS.

## 1. Purpose and goal

This tool checks three important macOS security features:

- Firewall
- FileVault
- System Integrity Protection (SIP)

It generates a readable security report.

## 2. Flowchart

```mermaid
flowchart TD
    A[Start] --> B[Check macOS]
    B --> C[Check Python version]
    C --> D[Check required commands]
    D --> E[Check Firewall]
    E --> F[Check FileVault]
    F --> G[Check SIP]
    G --> H[Generate report]
    H --> I[Save report]
    I --> J[End]
```

## 3. System requirements and installation

**Supported operating system: macOS only.**

This tool is designed specifically for macOS and is not supported on Windows or Linux.

Requirements:
- macOS
- Python 3.9 or newer
- No external Python packages required
- macOS system commands: `fdesetup`, `csrutil`, `sw_vers` and `socketfilterfw`

Clone the repository:

```bash
git clone https://github.com/mrdt11/mac-security-audit.git
cd mac-security-audit
```

Run the script:

```bash
python3 src/security_audit.py
```

Default report location: `reports/security-audit.txt`.

## 4. Flags and options

| Flag | Description |
|---|---|
| --help | Shows available options |
| --version | Displays the script version |
| --output PATH | Selects where the report is saved |

Examples:

```bash
python3 src/security_audit.py --help
python3 src/security_audit.py --version
python3 src/security_audit.py --output reports/my-report.txt
```


## 5. Exit codes

| Code | Meaning |
|---|---|
| 0 | All security checks returned `PASS` |
| 1 | At least one security check returned `WARNING` or `UNKNOWN` |
| 2 | Execution error: unsupported OS, Python older than 3.9, missing required system commands, or failure to save the report |

Example in a shell script:

    python3 src/security_audit.py
    case $? in
      0) echo "All checks passed" ;;
      1) echo "Review the audit report" ;;
      2) echo "Audit could not run" ;;
    esac

## 6. Testing

Run automated tests:

```bash
python3 -m unittest discover -s tests -v
```

Automated tests cover command handling, timeout handling, Firewall, FileVault, SIP, operating system validation and exit-code scenarios.

## 7. Example output

    MAC SECURITY AUDIT
    [PASS] Firewall: Firewall is enabled
    [WARNING] FileVault: FileVault is disabled
    [PASS] SIP: System Integrity Protection is enabled

![Mac Security Audit running in Terminal](security-audit.png)

## 8. Limitations

This tool is designed specifically for macOS.

It only checks security settings and does not change them.

It is a basic audit tool, not a complete security scanner.
