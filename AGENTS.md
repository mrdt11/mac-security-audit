# AGENTS.md

## Project overview
Mac Security Audit is a Python tool that performs basic security checks on macOS.

## Project structure
- README.md: Project documentation and usage instructions.
- AGENTS.md: Instructions for AI agents.
- VISION.md: Project vision and future goals.
- src/security_audit.py: Main application.
- tests/: Automated tests.
- reports/: Generated audit reports.

## Code standards
- Use Python 3.
- Prefer clear names and readable code.
- Use functions for separate security checks.
- Handle errors with clear messages.
- Use meaningful exit codes.
- Avoid unnecessary external dependencies.

## Guardrails
- Only support macOS.
- Never change system security settings automatically.
- Never disable Firewall, FileVault or SIP.
- Do not collect or transmit personal data.
- Test changes before merging them into main.
- Do not store passwords or sensitive information.

## Testing
Run automated tests with:

python3 -m unittest discover -s tests -v
