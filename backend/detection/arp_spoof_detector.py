
from collections import defaultdict, deque
from datetime import datetime
from threading import Lock
from time import monotonic
from uuid import uuid4

from scapy.layers.l2 import ARP


class ARPSpoofDetector:
    """
    Detect suspicious ARP IP-to-MAC mapping conflicts.

    Dynamic severity:
        LOW    : 3-5 conflicts
        MEDIUM : 6-11 conflicts
        HIGH   : 12+ conflicts

    Continuous conflicting ARP activity is grouped
    into one incident using an inactivity timeout.

    A conflict is suspicious, but does not prove
    that ARP spoofing has occurred.
    """

    SEVERITY_RANK = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    def __init__(
        self,
        conflict_threshold=3,
        time_window=10,
        cooldown=60,
        incident_idle_seconds=3.0,
        medium_multiplier=2.0,
        high_multiplier=4.0,
    ):
        if (
            conflict_threshold < 1
            or time_window <= 0
            or incident_idle_seconds <= 0
            or not (
                1 < medium_multiplier < high_multiplier
            )
        ):
            raise ValueError(
                "Invalid ARP spoof detection configuration"
            )

        self.conflict_threshold = conflict_threshold
        self.time_window = time_window
        self.cooldown = cooldown

        self.incident_idle_seconds = (
            incident_idle_seconds
        )
        self.medium_multiplier = medium_multiplier
        self.high_multiplier = high_multiplier

        # Original IP-to-MAC baseline.
        self.ip_mac_mapping = {}

        # Conflicting ARP observations.
        self.conflicts = defaultdict(deque)

        # Active incident tracking.
        self.incidents = {}

        # Preserve attribute for compatibility.
        self.last_alert = {}

        self.lock = Lock()

    def calculate_severity(self, conflict_count):
        """
        Calculate severity based on the number
        of conflicting ARP replies.
        """

        ratio = (
            conflict_count / self.conflict_threshold
        )

        if ratio >= self.high_multiplier:
            return "HIGH"

        if ratio >= self.medium_multiplier:
            return "MEDIUM"

        return "LOW"

    def process_packet(self, packet):
        """Analyse a captured ARP reply."""

        if ARP not in packet:
            return None

        arp = packet[ARP]

        # Only ARP replies.
        if int(arp.op) != 2:
            return None

        source_ip = str(arp.psrc)
        source_mac = str(arp.hwsrc).lower()

        if source_ip == "0.0.0.0":
            return None

        now = monotonic()

        with self.lock:

            previous_mac = self.ip_mac_mapping.get(
                source_ip
            )

            # First observation establishes a baseline.
            if previous_mac is None:
                self.ip_mac_mapping[source_ip] = source_mac
                return None

            # Same mapping is normal behaviour.
            if previous_mac == source_mac:
                return None

            # A conflicting mapping was observed.
            incident = self.incidents.get(source_ip)

            # New incident after inactivity.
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

                self.incidents[source_ip] = incident

                # Start a fresh conflict history.
                self.conflicts[source_ip].clear()

            incident["last_seen"] = now

            history = self.conflicts[source_ip]

            # Remove expired conflicts.
            while (
                history
                and now - history[0][0] > self.time_window
            ):
                history.popleft()

            history.append(
                (now, source_mac)
            )

            conflict_count = len(history)

            if conflict_count < self.conflict_threshold:
                return None

            # Dynamic severity classification.
            severity = self.calculate_severity(
                conflict_count
            )

            previous_severity = incident[
                "last_severity"
            ]

            # Avoid duplicate alerts for one incident.
            # Allow updates only when severity increases.
            if previous_severity is not None:

                if (
                    self.SEVERITY_RANK[severity]
                    <= self.SEVERITY_RANK[previous_severity]
                ):
                    return None

            incident["last_severity"] = severity

            return {
                "incident_key": (
                    "ARP_SPOOFING:" + incident["id"]
                ),
                "threat_type": "POSSIBLE_ARP_SPOOFING",
                "severity": severity,
                "source_ip": source_ip,
                "destination_ip": str(arp.pdst),
                "previous_mac": previous_mac,
                "observed_mac": source_mac,
                "conflict_count": conflict_count,
                "conflict_threshold": (
                    self.conflict_threshold
                ),
                "time_window_seconds": self.time_window,
                "timestamp": datetime.now().isoformat(
                    timespec="seconds"
                ),
                "description": (
                    f"IP address {source_ip} was observed "
                    f"advertising conflicting MAC addresses. "
                    f"Baseline MAC: {previous_mac}; "
                    f"Observed MAC: {source_mac}. "
                    f"{conflict_count} conflicting ARP "
                    f"replies were detected within "
                    f"{self.time_window} seconds. "
                    f"Severity: {severity}. "
                    f"Possible ARP spoofing requires "
                    f"investigation."
                ),
                "classification": "SUSPICIOUS",
                "detection_method": (
                    "ARP_IP_MAC_CONFLICT"
                ),
            }
