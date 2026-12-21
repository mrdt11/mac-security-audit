import unittest
from unittest.mock import patch, Mock

from src.security_audit import (
    check_firewall,
    check_filevault,
    check_sip,
    run_command,
)


class SecurityAuditTests(unittest.TestCase):

    @patch("src.security_audit.subprocess.run")
    def test_firewall_enabled(self, mock_run):
        mock_run.return_value = Mock(
            stdout="Firewall is enabled. (State = 1)",
            stderr="",
	    returncode=0
        )
        self.assertEqual(
            check_firewall(),
            ("PASS", "Firewall is enabled")
        )

    @patch("src.security_audit.subprocess.run")
    def test_filevault_disabled(self, mock_run):
        mock_run.return_value = Mock(
            stdout="FileVault is Off.",
            stderr="",
	    returncode=0
        )
        self.assertEqual(
            check_filevault(),
            ("WARNING", "FileVault is disabled")
        )

    @patch("src.security_audit.subprocess.run")
    def test_sip_enabled(self, mock_run):
        mock_run.return_value = Mock(
            stdout="System Integrity Protection status: enabled.",
            stderr="",
	    returncode=0
        )
        self.assertEqual(
            check_sip(),
            ("PASS", "System Integrity Protection is enabled")
        )

    @patch("src.security_audit.subprocess.run")
    def test_command_timeout(self, mock_run):
        import subprocess
        mock_run.side_effect = subprocess.TimeoutExpired("test", 15)

        result = run_command(["test"])
        self.assertIn("Command timed out", result)


if __name__ == "__main__":
    unittest.main()
