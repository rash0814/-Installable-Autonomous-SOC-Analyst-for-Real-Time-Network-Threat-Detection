
from collections import defaultdict, deque
from datetime import datetime
from threading import Lock
from time import monotonic
from uuid import uuid4

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.inet6 import IPv6


class DNSFloodDetector:
    """
    Rule-based DNS flood detection.

    Detects high DNS query volume combined with
    suspicious query patterns.

    Groups continuous activity into one incident.
    Severity thresholds are configurable project
    parameters, not validated industry standards.
    """

    SEVERITY_RANK = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    def __init__(
        self,
        time_window=10,
        query_threshold=100,
        unique_domain_threshold=30,
        repeated_query_threshold=70,
        cooldown=60,
        incident_idle_seconds=3.0,
        medium_multiplier=2.0,
        high_multiplier=4.0,
    ):
        if (
            time_window <= 0
            or query_threshold < 1
            or unique_domain_threshold < 1
            or repeated_query_threshold < 1
            or incident_idle_seconds <= 0
            or not (
                1 < medium_multiplier < high_multiplier
            )
        ):
            raise ValueError(
                "Invalid DNS flood detector configuration"
            )

        self.time_window = time_window
        self.query_threshold = query_threshold
        self.unique_domain_threshold = (
            unique_domain_threshold
        )
        self.repeated_query_threshold = (
            repeated_query_threshold
        )
        self.cooldown = cooldown

        self.incident_idle_seconds = (
            incident_idle_seconds
        )
        self.medium_multiplier = medium_multiplier
        self.high_multiplier = high_multiplier

        self.query_history = defaultdict(deque)
        self.incidents = {}
        self.lock = Lock()

    def calculate_severity(self, query_count):
        """
        Calculate severity using query volume
        relative to the detection threshold.
        """

        ratio = query_count / self.query_threshold

        if ratio >= self.high_multiplier:
            return "HIGH"

        if ratio >= self.medium_multiplier:
            return "MEDIUM"

        return "LOW"

    def process_packet(self, packet, interface_name=None):
        """Analyse one captured DNS query packet."""

        if DNS not in packet or DNSQR not in packet:
            return None

        dns = packet[DNS]

        # Only DNS queries, not responses.
        if int(dns.qr) != 0:
            return None

        if IP in packet:
            source_ip = str(packet[IP].src)
            destination_ip = str(packet[IP].dst)

        elif IPv6 in packet:
            source_ip = str(packet[IPv6].src)
            destination_ip = str(packet[IPv6].dst)

        else:
            return None

        # Restrict detection to DNS destination port 53.
        if UDP in packet:
            destination_port = int(packet[UDP].dport)

        elif TCP in packet:
            destination_port = int(packet[TCP].dport)

        else:
            return None

        if destination_port != 53:
            return None

        try:
            query_name = dns.qd.qname.decode(
                "utf-8",
                errors="ignore"
            ).lower().rstrip(".")

        except (AttributeError, TypeError, UnicodeError):
            return None

        if not query_name:
            return None

        now = monotonic()

        # Separate monitoring interfaces and source/dest pairs.
        key = (
            interface_name or "unknown",
            source_ip,
            destination_ip,
        )

        with self.lock:

            incident = self.incidents.get(key)

            # New incident after DNS inactivity.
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
                self.query_history[key].clear()

            incident["last_seen"] = now

            history = self.query_history[key]
            history.append((now, query_name))

            # Sliding observation window.
            while (
                history
                and now - history[0][0] > self.time_window
            ):
                history.popleft()

            query_count = len(history)

            unique_domains = len({
                name for _, name in history
            })

            domain_counts = {}

            for _, name in history:
                domain_counts[name] = (
                    domain_counts.get(name, 0) + 1
                )

            max_repeated_queries = max(
                domain_counts.values()
            )

            # Preserve original detection conditions.
            high_query_volume = (
                query_count >= self.query_threshold
            )

            suspicious_pattern = (
                unique_domains
                >= self.unique_domain_threshold
                or max_repeated_queries
                >= self.repeated_query_threshold
            )

            if not (
                high_query_volume
                and suspicious_pattern
            ):
                return None

            severity = self.calculate_severity(
                query_count
            )

            previous_severity = incident[
                "last_severity"
            ]

            # Suppress duplicates for the same incident.
            # Allow only severity escalation.
            if previous_severity is not None:

                if (
                    self.SEVERITY_RANK[severity]
                    <= self.SEVERITY_RANK[previous_severity]
                ):
                    return None

            incident["last_severity"] = severity

            return {
                "incident_key": (
                    "DNS_FLOOD:" + incident["id"]
                ),
                "threat_type": "POSSIBLE_DNS_FLOOD",
                "severity": severity,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "interface": interface_name or "unknown",
                "query_count": query_count,
                "unique_domains": unique_domains,
                "max_repeated_queries": max_repeated_queries,
                "time_window_seconds": self.time_window,
                "timestamp": datetime.now().isoformat(
                    timespec="seconds"
                ),
                "classification": "SUSPICIOUS",
                "detection_method": (
                    "DNS_QUERY_RATE_AND_PATTERN"
                ),
                "description": (
                    f"Possible DNS flood detected from "
                    f"{source_ip} towards {destination_ip}. "
                    f"{query_count} DNS queries were "
                    f"observed within {self.time_window} "
                    f"seconds. Unique queried domains: "
                    f"{unique_domains}. Maximum repeated "
                    f"queries for one domain: "
                    f"{max_repeated_queries}. "
                    f"Severity: {severity}. "
                    f"Further investigation is required."
                ),
            }
