
import subprocess
import unittest

from unittest.mock import patch, Mock

from src.security_audit import (
    check_firewall,
    check_filevault,
    check_sip,
    run_command,
    main,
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

    def test_linux_is_checked_before_dependencies(self):
        with patch("src.security_audit.sys.platform", "linux"), \
             patch("src.security_audit.check_dependencies") as mock_dependencies, \
             patch("src.security_audit.check_python_version") as mock_python, \
             patch("builtins.print") as mock_print, \
             patch("sys.argv", ["security_audit"]):

            self.assertEqual(main(), 2)
            mock_print.assert_any_call("Error: This script only supports macOS.")
            mock_dependencies.assert_not_called()
            mock_python.assert_not_called()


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
        mock_run.side_effect = subprocess.TimeoutExpired("test", 15)
        result = run_command(["test"])
        self.assertIn("Command timed out", result)

    @patch("src.security_audit.subprocess.run")
    def test_command_not_found(self, mock_run):
        mock_run.side_effect = FileNotFoundError
        result = run_command(["missing-command"])
        self.assertIn("Command not found", result)

    @patch("src.security_audit.subprocess.run")
    def test_command_returns_error(self, mock_run):
        mock_run.return_value = Mock(
            stdout="",
            stderr="Permission denied",
            returncode=1
        )
        result = run_command(["test"])
        self.assertIn("Command failed", result)

    @patch("src.security_audit.subprocess.run")
    def test_command_success(self, mock_run):
        mock_run.return_value = Mock(
            stdout="Test successful",
            stderr="",
            returncode=0
        )
        self.assertEqual(run_command(["test"]), "Test successful")


if __name__ == "__main__":
    unittest.main()
