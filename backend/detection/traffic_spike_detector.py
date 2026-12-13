
from collections import deque
from datetime import datetime
from statistics import median
from threading import Lock
from time import monotonic
from uuid import uuid4


class TrafficSpikeDetector:
    """
    Rule-based high-volume traffic spike detector.

    Uses an adaptive rolling baseline and additional
    suspicious behaviour before generating alerts.

    One continuous spike incident produces one alert
    record, with severity escalation updates.

    Severity thresholds are project-defined parameters,
    not universally validated security standards.
    """

    SEVERITY_RANK = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    def __init__(
        self,
        baseline_window=60,
        minimum_baseline_samples=20,
        spike_multiplier=5.0,
        minimum_packets_per_second=300,
        consecutive_windows=3,
        cooldown=60,
        incident_idle_seconds=5.0,
        medium_multiplier=10.0,
        high_multiplier=20.0,
    ):
        if (
            baseline_window < minimum_baseline_samples
            or minimum_baseline_samples < 1
            or spike_multiplier <= 1
            or minimum_packets_per_second < 0
            or consecutive_windows < 1
            or incident_idle_seconds <= 0
            or not (
                spike_multiplier
                < medium_multiplier
                < high_multiplier
            )
        ):
            raise ValueError(
                "Invalid traffic spike configuration"
            )

        self.baseline_window = baseline_window
        self.minimum_baseline_samples = (
            minimum_baseline_samples
        )
        self.spike_multiplier = spike_multiplier
        self.minimum_packets_per_second = (
            minimum_packets_per_second
        )
        self.consecutive_windows = consecutive_windows
        self.cooldown = cooldown

        self.incident_idle_seconds = (
            incident_idle_seconds
        )
        self.medium_multiplier = medium_multiplier
        self.high_multiplier = high_multiplier

        self.normal_rates = deque(
            maxlen=baseline_window
        )

        self.consecutive_spikes = 0

        # Preserve original attribute.
        self.last_alert_time = None

        # One active spike incident at a time.
        self.active_incident = None

        self.lock = Lock()

    # --------------------------------------------------
    # CALCULATE DYNAMIC SEVERITY
    # --------------------------------------------------

    def calculate_severity(
        self,
        spike_ratio,
        syn_ratio,
        destination_concentration,
    ):
        """
        Assign severity based on traffic intensity
        and additional suspicious indicators.
        """

        strong_syn_evidence = syn_ratio >= 0.75

        strong_concentration = (
            destination_concentration >= 0.95
        )

        strong_evidence = (
            strong_syn_evidence
            or strong_concentration
        )

        if (
            spike_ratio >= self.high_multiplier
            and strong_evidence
        ):
            return "HIGH"

        if (
            spike_ratio >= self.medium_multiplier
            or strong_evidence
        ):
            return "MEDIUM"

        return "LOW"

    # --------------------------------------------------
    # PROCESS TRAFFIC STATISTICS
    # --------------------------------------------------

    def process_statistics(self, statistics):
        """
        Process a completed traffic statistics window.

        Returns an alert dictionary when a new
        incident is detected or severity increases.
        """

        now = datetime.now()
        now_mono = monotonic()

        packet_rate = float(
            statistics.get("packets_per_second", 0)
        )

        total_packets = int(
            statistics.get("total_packets", 0)
        )

        syn_packets = int(
            statistics.get("tcp_syn_packets", 0)
        )

        top_destinations = statistics.get(
            "top_destinations", []
        )

        # ----------------------------------------------
        # SOURCE IP INFORMATION
        # ----------------------------------------------

        # Actual dominant source IP collected
        # by traffic_service.py.
        dominant_source_ip = statistics.get(
            "dominant_source_ip"
        )

        # Other source IPs contributing traffic
        # to the main destination.
        top_sources = statistics.get(
            "top_sources_for_destination", []
        )

        # ----------------------------------------------
        # DETECTION LOGIC
        # ----------------------------------------------

        with self.lock:

            # Build baseline using normal traffic.
            if (
                len(self.normal_rates)
                < self.minimum_baseline_samples
            ):
                self.normal_rates.append(packet_rate)
                return None

            baseline_rate = max(
                median(self.normal_rates),
                1.0
            )

            spike_ratio = (
                packet_rate / baseline_rate
            )

            is_spike = (
                packet_rate
                >= self.minimum_packets_per_second
                and spike_ratio
                >= self.spike_multiplier
            )

            if not is_spike:
                self.consecutive_spikes = 0

                self.normal_rates.append(
                    packet_rate
                )

                # End the current incident after
                # sustained inactivity.
                if self.active_incident is not None:

                    elapsed = (
                        now_mono
                        - self.active_incident["last_seen"]
                    )

                    if elapsed > self.incident_idle_seconds:
                        self.active_incident = None

                return None

            self.consecutive_spikes += 1

            if (
                self.consecutive_spikes
                < self.consecutive_windows
            ):
                return None

            syn_ratio = (
                syn_packets / total_packets
                if total_packets > 0
                else 0
            )

            syn_suspicious = (
                syn_packets >= 50
                and syn_ratio >= 0.5
            )

            top_destination = (
                top_destinations[0]
                if top_destinations
                else None
            )

            destination_concentration = 0.0

            if (
                top_destination
                and total_packets > 0
            ):
                destination_concentration = (
                    top_destination.get("packets", 0)
                    / total_packets
                )

            concentrated_traffic = (
                destination_concentration >= 0.8
            )

            # Volume alone is not sufficient.
            if not (
                syn_suspicious
                or concentrated_traffic
            ):
                return None

            # Start a new incident only after the
            # previous one has ended.
            if (
                self.active_incident is None
                or (
                    now_mono
                    - self.active_incident["last_seen"]
                    > self.incident_idle_seconds
                )
            ):
                self.active_incident = {
                    "id": uuid4().hex,
                    "last_seen": now_mono,
                    "last_severity": None,
                }

            incident = self.active_incident
            incident["last_seen"] = now_mono

            severity = self.calculate_severity(
                spike_ratio,
                syn_ratio,
                destination_concentration,
            )

            previous_severity = incident[
                "last_severity"
            ]

            # Same incident: update only when
            # severity increases.
            if previous_severity is not None:

                if (
                    self.SEVERITY_RANK[severity]
                    <= self.SEVERITY_RANK[previous_severity]
                ):
                    return None

            incident["last_severity"] = severity

            self.last_alert_time = now

            # ------------------------------------------
            # GENERATE ALERT
            # ------------------------------------------

            return {
                "incident_key": (
                    "TRAFFIC_SPIKE:" + incident["id"]
                ),

                "timestamp": now.isoformat(
                    timespec="seconds"
                ),

                "threat_type": (
                    "POSSIBLE_HIGH_VOLUME_ATTACK"
                ),

                "severity": severity,

                "classification": "SUSPICIOUS",

                "detection_method": (
                    "ADAPTIVE_BASELINE_AND_BEHAVIOURAL_RULES"
                ),

                # NEW: Actual dominant source IP.
                "source_ip": dominant_source_ip,

                # NEW: Source IP evidence.
                "top_sources": top_sources,

                "packets_per_second": packet_rate,

                "baseline_packets_per_second": round(
                    baseline_rate, 2
                ),

                "spike_multiplier": round(
                    spike_ratio, 2
                ),

                "consecutive_spike_windows": (
                    self.consecutive_spikes
                ),

                "tcp_syn_packets": syn_packets,

                "tcp_syn_ratio": round(
                    syn_ratio, 3
                ),

                "destination_concentration": round(
                    destination_concentration, 3
                ),

                "destination_ip": (
                    top_destination.get("ip")
                    if top_destination
                    else None
                ),

                "description": (
                    "Sustained traffic spike detected "
                    "with additional suspicious network "
                    "behaviour. Traffic rate: "
                    f"{packet_rate:.2f} packets/sec. "
                    f"Baseline: {baseline_rate:.2f} "
                    f"packets/sec. Increase: "
                    f"{spike_ratio:.2f}x. "
                    f"Severity: {severity}. "
                    "Further investigation is required."
                ),
            }
