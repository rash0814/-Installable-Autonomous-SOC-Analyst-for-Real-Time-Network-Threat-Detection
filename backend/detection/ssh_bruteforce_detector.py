
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from uuid import uuid4
import re


class SSHBruteForceDetector:
    """
    Detect repeated failed SSH logins.

    One continuous attack incident produces one
    alert, with severity updates as activity grows.
    """

    FAILED_LOGIN_PATTERN = re.compile(
        r"Failed password for (?:invalid user )?"
        r".+? from ([0-9a-fA-F:.]+) port \d+ ssh2"
    )

    SEVERITY_RANK = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    def __init__(
        self,
        failed_attempt_threshold=5,
        time_window_minutes=10,
        cooldown_seconds=60,
        incident_idle_seconds=30,
        medium_multiplier=2,
        high_multiplier=4,
    ):
        self.failed_attempt_threshold = failed_attempt_threshold
        self.time_window = timedelta(
            minutes=time_window_minutes
        )
        self.cooldown = timedelta(
            seconds=cooldown_seconds
        )

        self.incident_idle = timedelta(
            seconds=incident_idle_seconds
        )

        self.medium_multiplier = medium_multiplier
        self.high_multiplier = high_multiplier

        self.failed_attempts = defaultdict(deque)
        self.incidents = {}
        self.lock = Lock()

    def calculate_severity(self, attempt_count):
        ratio = (
            attempt_count
            / self.failed_attempt_threshold
        )

        if ratio >= self.high_multiplier:
            return "HIGH"

        if ratio >= self.medium_multiplier:
            return "MEDIUM"

        return "LOW"

    def process_log(self, log_line, event_time=None):
        """Process one SSH authentication log entry."""

        match = self.FAILED_LOGIN_PATTERN.search(
            log_line
        )

        if not match:
            return None

        source_ip = match.group(1)

        if event_time is None:
            event_time = datetime.now(timezone.utc)

        if event_time.tzinfo is None:
            event_time = event_time.replace(
                tzinfo=timezone.utc
            )

        with self.lock:

            incident = self.incidents.get(source_ip)

            # Start a new incident after inactivity.
            if (
                incident is None
                or event_time - incident["last_seen"]
                > self.incident_idle
            ):
                incident = {
                    "id": uuid4().hex,
                    "last_seen": event_time,
                    "last_severity": None,
                }

                self.incidents[source_ip] = incident
                self.failed_attempts[source_ip].clear()

            incident["last_seen"] = event_time

            attempts = self.failed_attempts[source_ip]
            attempts.append(event_time)

            cutoff = event_time - self.time_window

            while attempts and attempts[0] < cutoff:
                attempts.popleft()

            attempt_count = len(attempts)

            if attempt_count < self.failed_attempt_threshold:
                return None

            severity = self.calculate_severity(
                attempt_count
            )

            previous_severity = incident[
                "last_severity"
            ]

            # Suppress duplicate severity events.
            if previous_severity is not None:
                if (
                    self.SEVERITY_RANK[severity]
                    <= self.SEVERITY_RANK[previous_severity]
                ):
                    return None

            incident["last_severity"] = severity

            return {
                "incident_key": (
                    "SSH_BRUTE_FORCE:" + incident["id"]
                ),
                "timestamp": event_time.isoformat(
                    timespec="seconds"
                ),
                "threat_type": "POSSIBLE_SSH_BRUTE_FORCE",
                "severity": severity,
                "classification": "SUSPICIOUS",
                "detection_method": (
                    "SSH_FAILED_LOGIN_THRESHOLD"
                ),
                "source_ip": source_ip,
                "destination_ip": None,
                "failed_attempts": attempt_count,
                "threshold": self.failed_attempt_threshold,
                "time_window_minutes": (
                    self.time_window.total_seconds() / 60
                ),
                "description": (
                    f"Source {source_ip} generated "
                    f"{attempt_count} failed SSH login "
                    f"attempts within "
                    f"{self.time_window.total_seconds() / 60:g} "
                    f"minutes. Severity: {severity}. "
                    f"Possible SSH brute-force activity "
                    f"requires investigation."
                ),
            }
