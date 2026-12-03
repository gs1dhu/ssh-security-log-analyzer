import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from ssh_log_analyzer import analyze_logs


class TestSSHLogAnalyzer(unittest.TestCase):

    def run_detection(self, logs):
        with TemporaryDirectory() as directory:
            log_file = Path(directory) / "test.log"
            log_file.write_text(
                "\n".join(logs), encoding="utf-8"
            )

            with patch("ssh_log_analyzer.LOG_FILE", log_file):
                return analyze_logs()

    def test_normal_login(self):
        logs = [
            "Accepted publickey for developer from 203.0.113.20"
        ]
        self.assertEqual(self.run_detection(logs), [])

    def test_single_failed_login(self):
        logs = [
            "Failed password for admin from 192.0.2.10"
        ]
        self.assertEqual(self.run_detection(logs), [])

    def test_repeated_failures(self):
        logs = [
            "Failed password for admin from 192.0.2.10"
        ] * 3

        alerts = self.run_detection(logs)

        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0].startswith("MEDIUM"))

    def test_potential_account_compromise(self):
        logs = [
            "Failed password for admin from 192.0.2.10"
        ] * 3

        logs.append(
            "Accepted password for admin from 192.0.2.10"
        )

        alerts = self.run_detection(logs)

        self.assertEqual(len(alerts), 2)
        self.assertTrue(alerts[1].startswith("HIGH"))

    def test_unrelated_ip_addresses(self):
        logs = [
            "Failed password for admin from 192.0.2.10",
            "Failed password for admin from 198.51.100.5",
            "Failed password for admin from 203.0.113.20"
        ]

        self.assertEqual(self.run_detection(logs), [])

    def test_malformed_log(self):
        self.assertEqual(
            self.run_detection(["Invalid log entry"]), []
        )

    def test_empty_log(self):
        self.assertEqual(self.run_detection([]), [])


if __name__ == "__main__":
    unittest.main()
