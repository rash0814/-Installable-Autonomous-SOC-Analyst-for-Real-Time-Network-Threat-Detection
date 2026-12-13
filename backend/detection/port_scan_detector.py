
from collections import defaultdict, deque
from datetime import datetime
from threading import Lock
from time import monotonic
from uuid import uuid4

from scapy.layers.inet import IP, TCP


class PortScanDetector:
    """
    Detect possible TCP SYN port scanning.

    Group packets into incidents so that one scan
    produces one database alert.

    Severity thresholds are configurable project
    parameters, not validated industry standards.
    """

    def __init__(
        self,
        port_threshold=20,
        time_window=10,
        cooldown=60,
        incident_idle_seconds=3.0,
        medium_multiplier=2.0,
        high_multiplier=4.0,
    ):
        if (
            port_threshold < 1
            or time_window <= 0
            or incident_idle_seconds <= 0
        ):
            raise ValueError(
                "Invalid port scan detection configuration"
            )

        self.port_threshold = port_threshold
        self.time_window = time_window
        self.cooldown = cooldown

        self.incident_idle_seconds = incident_idle_seconds
        self.medium_multiplier = medium_multiplier
        self.high_multiplier = high_multiplier

        self.attempts = defaultdict(deque)
        self.incidents = {}

        self.lock = Lock()

        self.last_cleanup = monotonic()
        self.cleanup_interval = 60

    def calculate_severity(self, unique_ports):
        """
        Calculate severity relative to the
        configured port detection threshold.
        """

        ratio = unique_ports / self.port_threshold

        if ratio >= self.high_multiplier:
            return "HIGH"

        if ratio >= self.medium_multiplier:
            return "MEDIUM"

        return "LOW"

    def cleanup_old_records(self, now):
        """Remove expired packet and incident records."""

        if now - self.last_cleanup < self.cleanup_interval:
            return

        for key, history in list(self.attempts.items()):

            while (
                history
                and now - history[0][0] > self.time_window
            ):
                history.popleft()

            if not history:
                del self.attempts[key]

        for key, incident in list(self.incidents.items()):

            if (
                now - incident["last_seen"]
                > max(
                    self.time_window,
                    self.incident_idle_seconds
                )
            ):
                del self.incidents[key]

        self.last_cleanup = now

    def process_packet(self, packet):
        """Analyse a captured TCP SYN packet."""

        if IP not in packet or TCP not in packet:
            return None

        tcp = packet[TCP]
        flags = int(tcp.flags)

        # SYN=1 and ACK=0
        if not (flags & 0x02) or (flags & 0x10):
            return None

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        source_port = int(tcp.sport)
        destination_port = int(tcp.dport)

        now = monotonic()

        key = (
            source_ip,
            destination_ip
        )

        with self.lock:

            self.cleanup_old_records(now)

            incident = self.incidents.get(key)

            # A new incident begins after an inactivity gap.
            if (
                incident is None
                or now - incident["last_seen"]
                > self.incident_idle_seconds
            ):

                incident = {
                    "id": uuid4().hex,
                    "last_seen": now,
                    "last_severity": None,
                }

                self.incidents[key] = incident

                # Start counting ports for the new scan.
                self.attempts[key].clear()

            incident["last_seen"] = now

            history = self.attempts[key]

            # Sliding time window
            while (
                history
                and now - history[0][0] > self.time_window
            ):
                history.popleft()

            # Avoid counting duplicate connections.
            existing_connections = {
                (src, dst)
                for _, src, dst in history
            }

            connection = (
                source_port,
                destination_port
            )

            if connection not in existing_connections:
                history.append(
                    (
                        now,
                        source_port,
                        destination_port
                    )
                )

            unique_ports = {
                dst
                for _, _, dst in history
            }

            unique_port_count = len(unique_ports)

            # Detection threshold
            if unique_port_count < self.port_threshold:
                return None

            # Dynamic severity
            severity = self.calculate_severity(
                unique_port_count
            )

            previous_severity = incident["last_severity"]

            severity_rank = {
                "LOW": 1,
                "MEDIUM": 2,
                "HIGH": 3
            }

            # Only emit an update when severity increases.
            if previous_severity is not None:

                if (
                    severity_rank[severity]
                    <= severity_rank[previous_severity]
                ):
                    return None

            incident["last_severity"] = severity

            return {
                "incident_key": (
                    "PORT_SCAN:" + incident["id"]
                ),
                "threat_type": "POSSIBLE_PORT_SCAN",
                "severity": severity,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "unique_ports": unique_port_count,
                "attempt_count": len(history),
                "time_window_seconds": self.time_window,
                "sample_ports": sorted(unique_ports)[:30],
                "timestamp": datetime.now().isoformat(
                    timespec="seconds"
                ),
                "description": (
                    f"Source {source_ip} contacted "
                    f"{unique_port_count} different TCP "
                    f"destination ports on {destination_ip} "
                    f"within {self.time_window} seconds. "
                    f"Severity: {severity} "
                    f"(project-defined risk level)."
                ),
                "classification": "SUSPICIOUS",
                "detection_method": (
                    "TCP_SYN_PORT_DIVERSITY"
                ),
            }
