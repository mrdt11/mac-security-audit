import io
import subprocess
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from src.security_audit import (
    check_firewall,
    check_filevault,
    check_sip,
    main,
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


class ExitCodeTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.output_path = Path(self.temp_dir.name) / "report.txt"

    def call_main(self):
        stdout = io.StringIO()
        with patch(
            "src.security_audit.sys.argv",
            ["security_audit.py", "--output", str(self.output_path)]
        ), redirect_stdout(stdout):
            exit_code = main()
        return exit_code, stdout.getvalue()

    @contextmanager
    def ready_environment(self, statuses=None):
        command_outputs = {
            "firewall": {
                "PASS": "Firewall is enabled. (State = 1)",
                "WARNING": "Firewall is disabled. (State = 0)",
                "UNKNOWN": "Command timed out",
            },
            "filevault": {
                "PASS": "FileVault is On.",
                "WARNING": "FileVault is Off.",
                "UNKNOWN": "Command failed",
            },
            "sip": {
                "PASS": "System Integrity Protection status: enabled.",
                "WARNING": "System Integrity Protection status: disabled.",
                "UNKNOWN": "Command timed out",
            },
        }
        active_statuses = {"firewall": "PASS", "filevault": "PASS", "sip": "PASS"}
        if statuses:
            active_statuses.update(statuses)

        def fake_run_command(command):
            if command[0] == "sw_vers":
                return "14.0"
            if command[0].endswith("socketfilterfw"):
                return command_outputs["firewall"][active_statuses["firewall"]]
            if command[0] == "fdesetup":
                return command_outputs["filevault"][active_statuses["filevault"]]
            if command[0] == "csrutil":
                return command_outputs["sip"][active_statuses["sip"]]
            return ""

        with patch("src.security_audit.sys.platform", "darwin"), \
             patch("src.security_audit.check_python_version", return_value=True), \
             patch("src.security_audit.check_dependencies", return_value=True), \
             patch("src.security_audit.run_command", side_effect=fake_run_command):
            yield

    def test_all_pass_returns_zero(self):
        with self.ready_environment():
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 0)
        self.assertIn("[PASS] Firewall", output)
        self.assertIn("[PASS] FileVault", output)
        self.assertIn("[PASS] SIP", output)
        self.assertTrue(self.output_path.exists())

    def test_warning_returns_one(self):
        with self.ready_environment({"filevault": "WARNING"}):
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 1)
        self.assertIn("[WARNING] FileVault", output)
        self.assertTrue(self.output_path.exists())

    def test_unknown_returns_one(self):
        with self.ready_environment({"firewall": "UNKNOWN"}):
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 1)
        self.assertIn("[UNKNOWN] Firewall", output)
        self.assertTrue(self.output_path.exists())

    def test_warning_and_unknown_returns_one(self):
        with self.ready_environment({"filevault": "WARNING", "sip": "UNKNOWN"}):
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 1)
        self.assertIn("[WARNING] FileVault", output)
        self.assertIn("[UNKNOWN] SIP", output)

    def test_unsupported_os_returns_two(self):
        with patch("src.security_audit.sys.platform", "linux"):
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 2)
        self.assertIn("only supports macOS", output)
        self.assertFalse(self.output_path.exists())

    def test_insufficient_python_version_returns_two(self):
        with patch("src.security_audit.sys.platform", "darwin"), \
             patch("src.security_audit.sys.version_info", (3, 8, 0)):
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 2)
        self.assertIn("Python 3.9 or newer", output)
        self.assertFalse(self.output_path.exists())

    def test_missing_dependency_returns_two(self):
        with patch("src.security_audit.sys.platform", "darwin"), \
             patch("src.security_audit.check_python_version", return_value=True), \
             patch("src.security_audit.shutil.which", return_value=None), \
             patch("src.security_audit.Path.exists", return_value=False):
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 2)
        self.assertIn("Missing required system commands", output)
        self.assertFalse(self.output_path.exists())

    def test_report_save_failure_returns_two(self):
        with self.ready_environment(), \
             patch("src.security_audit.Path.write_text", side_effect=OSError("Permission denied")):
            exit_code, output = self.call_main()

        self.assertEqual(exit_code, 2)
        self.assertIn("Could not save report", output)


if __name__ == "__main__":
    unittest.main()
