
import json
import os
import re
import shlex
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

from backend.database.alert_database import AlertDatabase
from backend.detection.ssh_bruteforce_detector import SSHBruteForceDetector


class SSHLogCollector:
    """
    Collect SSH authentication logs from Kali Linux,
    detect possible brute-force attacks, and persist
    the journal cursor across backend restarts.
    """

    def __init__(
        self,
        host="192.168.56.10",
        username="kali",
        polling_interval=5
    ):
        self.host = host
        self.username = username
        self.polling_interval = polling_interval

        self.ssh_key = (
            Path.home() / ".ssh" / "soc_kali_ed25519"
        )

        self.detector = SSHBruteForceDetector(
            failed_attempt_threshold=5,
            time_window_minutes=10,
            cooldown_seconds=60,
            incident_idle_seconds=30
        )

        self.database = AlertDatabase()

        self.stop_event = threading.Event()
        self.thread = None

        self.cursor_file = (
            Path(__file__).resolve().parents[2]
            / "data"
            / "ssh_journal_cursor.json"
        )

        self.last_cursor = self.load_cursor()

    def load_cursor(self):
        """Load the last saved journal cursor."""

        if not self.cursor_file.exists():
            print("[SSH COLLECTOR] No saved cursor found")
            return None

        try:
            with self.cursor_file.open(
                "r", encoding="utf-8"
            ) as file:
                data = json.load(file)

            if (
                data.get("host") != self.host
                or data.get("username") != self.username
            ):
                print(
                    "[SSH COLLECTOR] Cursor belongs "
                    "to another SSH source"
                )
                return None

            cursor = data.get("cursor")

            if not isinstance(cursor, str) or not cursor:
                return None

            print("[SSH COLLECTOR] Saved cursor loaded")
            return cursor

        except (OSError, ValueError, TypeError) as error:
            print(
                f"[SSH COLLECTOR] Cursor load error: {error}"
            )
            return None

    def save_cursor(self, cursor):
        """Atomically save a processed cursor."""

        self.cursor_file.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temporary_file = self.cursor_file.with_suffix(
            ".tmp"
        )

        data = {
            "host": self.host,
            "username": self.username,
            "cursor": cursor
        }

        try:
            with temporary_file.open(
                "w", encoding="utf-8"
            ) as file:
                json.dump(data, file, indent=2)
                file.flush()
                os.fsync(file.fileno())

            os.replace(
                temporary_file,
                self.cursor_file
            )

            self.last_cursor = cursor

        finally:
            if temporary_file.exists():
                temporary_file.unlink()

    def fetch_logs(self):
        """Fetch SSH journal entries from Kali Linux."""

        remote_command = (
            "journalctl -u ssh --no-pager "
            "--output=export"
        )

        if self.last_cursor:
            remote_command += (
                " --after-cursor="
                + shlex.quote(self.last_cursor)
            )
        else:
            remote_command += " -n 1"

        command = [
            "ssh",
            "-i", str(self.ssh_key),
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            f"{self.username}@{self.host}",
            remote_command
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=15,
            check=True
        )

        return result.stdout

    def process_logs(self, raw_logs):
        """Process and checkpoint journal entries."""

        entries = re.split(
            r"(?=^__CURSOR=)",
            raw_logs,
            flags=re.MULTILINE
        )

        for entry in entries:
            if not entry.strip():
                continue

            cursor = None
            message = None
            event_time = None

            for line in entry.splitlines():

                if line.startswith("__CURSOR="):
                    cursor = line.split("=", 1)[1]

                elif line.startswith("MESSAGE="):
                    message = line.split("=", 1)[1]

                elif line.startswith("__REALTIME_TIMESTAMP="):
                    raw_timestamp = line.split("=", 1)[1]

                    try:
                        event_time = datetime.fromtimestamp(
                            int(raw_timestamp) / 1_000_000,
                            tz=timezone.utc
                        )
                    except (ValueError, OverflowError):
                        event_time = None

            if not cursor:
                continue

            if message:
                alert = self.detector.process_log(
                    message,
                    event_time=event_time
                )

                if alert:
                    alert["interface"] = (
                        "Kali Linux SSH Authentication Logs"
                    )

                    alert["destination_ip"] = self.host

                    alert_id = self.database.save_alert(
                        alert
                    )

                    print(
                        "[SSH BRUTE-FORCE DETECTED] "
                        f"Source={alert['source_ip']} | "
                        f"Attempts={alert['failed_attempts']} | "
                        f"Severity={alert['severity']} | "
                        f"Database ID={alert_id}"
                    )

            self.save_cursor(cursor)

    def monitoring_loop(self):
        """Continuously poll SSH logs."""

        print("[SSH COLLECTOR] Started")

        while not self.stop_event.is_set():
            try:
                logs = self.fetch_logs()

                if logs.strip():
                    self.process_logs(logs)

            except Exception as error:
                print(
                    f"[SSH COLLECTOR ERROR] {error}"
                )

            self.stop_event.wait(
                self.polling_interval
            )

        print("[SSH COLLECTOR] Stopped")

    def start(self):
        """Start background SSH log collection."""

        if self.thread and self.thread.is_alive():
            return

        self.stop_event.clear()

        self.thread = threading.Thread(
            target=self.monitoring_loop,
            daemon=True
        )

        self.thread.start()

    def stop(self):
        """Stop background SSH log collection."""

        self.stop_event.set()

        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=5)
