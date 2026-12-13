
from collections import deque
from datetime import datetime
from statistics import median
from threading import Lock
from time import monotonic
from uuid import uuid4


class DistributedSpikeDetector:
    """
    Rule-based detection of possible distributed TCP SYN
    traffic spikes using an adaptive traffic baseline.

    Detection conditions:
    1. High packet rate
    2. Significant increase over baseline
    3. High TCP SYN count and ratio
    4. Multiple unique SYN source IPs
    5. SYN traffic concentrated on one destination
    6. Consecutive suspicious monitoring windows

    One continuous incident has one incident_key.
    Severity escalation updates the existing database alert.

    Alerts indicate suspicious traffic, not confirmed DDoS.
    Severity thresholds are project-defined heuristics.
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
        minimum_packets_per_second=300,
        spike_multiplier=5.0,
        minimum_source_ips=3,
        minimum_syn_packets=50,
        minimum_syn_ratio=0.5,
        minimum_destination_concentration=0.6,
        consecutive_windows=3,
        cooldown=60,
        incident_idle_seconds=5.0,
        medium_multiplier=10.0,
        high_multiplier=20.0,
    ):
        if (
            baseline_window < minimum_baseline_samples
            or minimum_baseline_samples < 1
            or minimum_packets_per_second < 0
            or spike_multiplier <= 1
            or minimum_source_ips < 2
            or minimum_syn_packets < 1
            or not (0 < minimum_syn_ratio <= 1)
            or not (
                0 < minimum_destination_concentration <= 1
            )
            or consecutive_windows < 1
            or incident_idle_seconds <= 0
            or not (
                spike_multiplier
                < medium_multiplier
                < high_multiplier
            )
        ):
            raise ValueError(
                "Invalid distributed spike configuration"
            )

        self.baseline_rates = deque(
            maxlen=baseline_window
        )

        self.minimum_baseline_samples = (
            minimum_baseline_samples
        )
        self.minimum_packets_per_second = (
            minimum_packets_per_second
        )
        self.spike_multiplier = spike_multiplier

        self.minimum_source_ips = minimum_source_ips
        self.minimum_syn_packets = minimum_syn_packets
        self.minimum_syn_ratio = minimum_syn_ratio

        self.minimum_destination_concentration = (
            minimum_destination_concentration
        )

        self.required_consecutive_windows = (
            consecutive_windows
        )

        # Preserved for compatibility.
        self.cooldown = cooldown
        self.last_alert_time = 0.0

        self.incident_idle_seconds = (
            incident_idle_seconds
        )
        self.medium_multiplier = medium_multiplier
        self.high_multiplier = high_multiplier

        self.consecutive_spikes = 0
        self.current_destination = None

        # Active incidents tracked separately per destination.
        self.active_incidents = {}

        self.lock = Lock()

    # --------------------------------------------------
    # RESET CONSECUTIVE WINDOW COUNTER
    # --------------------------------------------------

    def _reset_spike_counter(self):
        self.consecutive_spikes = 0
        self.current_destination = None

    # --------------------------------------------------
    # EXPIRE INACTIVE INCIDENTS
    # --------------------------------------------------

    def _expire_incidents(self, now_mono):

        expired = []

        for destination_ip, incident in (
            self.active_incidents.items()
        ):
            elapsed = (
                now_mono - incident["last_seen"]
            )

            if elapsed > self.incident_idle_seconds:
                expired.append(destination_ip)

        for destination_ip in expired:
            del self.active_incidents[destination_ip]

    # --------------------------------------------------
    # CALCULATE DYNAMIC SEVERITY
    # --------------------------------------------------

    def calculate_severity(
        self,
        multiplier,
        syn_ratio,
        destination_concentration,
        unique_source_ips,
    ):
        """
        Severity considers:
        - Traffic increase relative to baseline
        - TCP SYN ratio
        - Destination concentration
        - Number of unique SYN source IPs

        These are configurable project heuristics,
        not proof of an actual distributed attack.
        """

        strong_syn_evidence = (
            syn_ratio >= 0.80
        )

        strong_concentration = (
            destination_concentration >= 0.85
        )

        many_sources = (
            unique_source_ips
            >= max(self.minimum_source_ips * 3, 9)
        )

        strong_evidence = (
            strong_syn_evidence
            and strong_concentration
        )

        # HIGH: very large increase plus strong
        # behavioural evidence and many sources.
        if (
            multiplier >= self.high_multiplier
            and strong_evidence
            and many_sources
        ):
            return "HIGH"

        # MEDIUM: stronger intensity or evidence.
        if (
            multiplier >= self.medium_multiplier
            or strong_evidence
            or unique_source_ips
            >= self.minimum_source_ips * 2
        ):
            return "MEDIUM"

        return "LOW"

    # --------------------------------------------------
    # PROCESS LIVE TRAFFIC STATISTICS
    # --------------------------------------------------

    def process_statistics(self, snapshot):

        now = datetime.now()
        current_time = monotonic()

        pps = float(
            snapshot.get("packets_per_second", 0)
        )

        total_packets = int(
            snapshot.get("total_packets", 0)
        )

        syn_packets = int(
            snapshot.get("tcp_syn_packets", 0)
        )

        syn_destinations = (
            snapshot.get("syn_destinations") or []
        )

        top_destinations = (
            snapshot.get("top_destinations") or []
        )

        with self.lock:

            self._expire_incidents(current_time)

            # ------------------------------------------
            # STEP 1: COLLECT BASELINE
            # ------------------------------------------

            if (
                len(self.baseline_rates)
                < self.minimum_baseline_samples
            ):
                self.baseline_rates.append(pps)

                print(
                    "[DISTRIBUTED DEBUG] "
                    "Collecting baseline: "
                    f"{len(self.baseline_rates)}/"
                    f"{self.minimum_baseline_samples}",
                    flush=True
                )

                return None

            baseline = max(
                median(self.baseline_rates),
                1.0
            )

            multiplier = pps / baseline

            syn_ratio = (
                syn_packets / total_packets
                if total_packets > 0
                else 0.0
            )

            print(
                "[DISTRIBUTED DEBUG] "
                f"PPS={pps:.1f} | "
                f"Baseline={baseline:.1f} | "
                f"Multiplier={multiplier:.2f} | "
                f"SYN={syn_packets} | "
                f"SYN Ratio={syn_ratio:.2f} | "
                f"Total={total_packets} | "
                f"SYN Destinations={syn_destinations}",
                flush=True
            )

            # ------------------------------------------
            # STEP 2: CHECK TRAFFIC RATE
            # ------------------------------------------

            high_traffic = (
                pps >= self.minimum_packets_per_second
                and multiplier >= self.spike_multiplier
            )

            if not high_traffic:

                print(
                    "[DISTRIBUTED DEBUG] "
                    "Condition failed: "
                    "Traffic rate or baseline multiplier",
                    flush=True
                )

                self._reset_spike_counter()
                self.baseline_rates.append(pps)

                return None

            # ------------------------------------------
            # STEP 3: CHECK TCP SYN ACTIVITY
            # ------------------------------------------

            suspicious_syn_activity = (
                syn_packets >= self.minimum_syn_packets
                and syn_ratio >= self.minimum_syn_ratio
            )

            if not suspicious_syn_activity:

                print(
                    "[DISTRIBUTED DEBUG] "
                    "Condition failed: "
                    "SYN count or SYN ratio",
                    flush=True
                )

                self._reset_spike_counter()
                return None

            # ------------------------------------------
            # STEP 4: FIND DISTRIBUTED DESTINATION
            # ------------------------------------------

            suspicious_destination = None
            highest_concentration = 0.0

            for destination in syn_destinations:

                destination_ip = destination.get("ip")

                destination_syn_packets = int(
                    destination.get("syn_packets", 0)
                )

                unique_syn_sources = int(
                    destination.get("unique_syn_sources", 0)
                )

                if not destination_ip:
                    continue

                destination_concentration = (
                    destination_syn_packets / total_packets
                    if total_packets > 0
                    else 0.0
                )

                print(
                    "[DISTRIBUTED DEBUG] "
                    f"Destination={destination_ip} | "
                    f"SYN Sources={unique_syn_sources} | "
                    f"Destination SYN="
                    f"{destination_syn_packets} | "
                    f"Concentration="
                    f"{destination_concentration:.2f}",
                    flush=True
                )

                distributed_sources = (
                    unique_syn_sources
                    >= self.minimum_source_ips
                )

                concentrated_traffic = (
                    destination_concentration
                    >= self.minimum_destination_concentration
                )

                if (
                    distributed_sources
                    and concentrated_traffic
                    and destination_concentration
                    > highest_concentration
                ):
                    highest_concentration = (
                        destination_concentration
                    )

                    suspicious_destination = {
                        "ip": destination_ip,
                        "syn_packets": (
                            destination_syn_packets
                        ),
                        "unique_syn_sources": (
                            unique_syn_sources
                        ),
                        "concentration": (
                            destination_concentration
                        ),
                    }

            if suspicious_destination is None:

                print(
                    "[DISTRIBUTED DEBUG] "
                    "Condition failed: "
                    "Unique SYN sources or "
                    "destination concentration",
                    flush=True
                )

                self._reset_spike_counter()
                return None

            # ------------------------------------------
            # STEP 5: CHECK CONSECUTIVE WINDOWS
            # ------------------------------------------

            destination_ip = (
                suspicious_destination["ip"]
            )

            if self.current_destination == destination_ip:
                self.consecutive_spikes += 1
            else:
                self.current_destination = destination_ip
                self.consecutive_spikes = 1

            print(
                "[DISTRIBUTED DEBUG] "
                "Qualified consecutive windows="
                f"{self.consecutive_spikes}/"
                f"{self.required_consecutive_windows}",
                flush=True
            )

            if (
                self.consecutive_spikes
                < self.required_consecutive_windows
            ):
                return None

            # ------------------------------------------
            # STEP 6: INCIDENT MANAGEMENT
            # ------------------------------------------

            incident = self.active_incidents.get(
                destination_ip
            )

            if incident is None:

                incident = {
                    "id": uuid4().hex,
                    "last_seen": current_time,
                    "last_severity": None,
                }

                self.active_incidents[
                    destination_ip
                ] = incident

            incident["last_seen"] = current_time

            unique_source_ips = (
                suspicious_destination[
                    "unique_syn_sources"
                ]
            )

            destination_concentration = (
                suspicious_destination[
                    "concentration"
                ]
            )

            severity = self.calculate_severity(
                multiplier=multiplier,
                syn_ratio=syn_ratio,
                destination_concentration=(
                    destination_concentration
                ),
                unique_source_ips=unique_source_ips,
            )

            previous_severity = incident[
                "last_severity"
            ]

            # Do not create duplicate alerts.
            # Only emit an update if severity increases.
            if previous_severity is not None:

                if (
                    self.SEVERITY_RANK[severity]
                    <= self.SEVERITY_RANK[previous_severity]
                ):
                    return None

            incident["last_severity"] = severity
            self.last_alert_time = current_time

            # ------------------------------------------
            # STEP 7: SOURCE IP ATTRIBUTION
            # ------------------------------------------

            # traffic_service.py currently supplies
            # sources for its top destination only.
            # Use them only when that destination
            # matches this distributed incident.
            top_destination_ip = (
                top_destinations[0].get("ip")
                if top_destinations
                else None
            )

            source_ip = None
            top_sources = []

            if top_destination_ip == destination_ip:

                source_ip = snapshot.get(
                    "dominant_source_ip"
                )

                top_sources = snapshot.get(
                    "top_sources_for_destination", []
                ) or []

            # Individual source addresses are not
            # necessarily available in syn_destinations.
            # Never invent missing IP addresses.

            # ------------------------------------------
            # STEP 8: GENERATE ALERT
            # ------------------------------------------

            alert = {
                "incident_key": (
                    "DISTRIBUTED_SPIKE:"
                    + incident["id"]
                ),

                "timestamp": now.isoformat(
                    timespec="seconds"
                ),

                "threat_type": (
                    "POSSIBLE_DISTRIBUTED_TRAFFIC_SPIKE"
                ),

                "severity": severity,

                "classification": "SUSPICIOUS",

                "detection_method": (
                    "MULTI_SOURCE_ADAPTIVE_TRAFFIC_RULES"
                ),

                "source_ip": source_ip,

                "top_sources": top_sources,

                "packets_per_second": round(
                    pps, 2
                ),

                "baseline_packets_per_second": round(
                    baseline, 2
                ),

                "spike_multiplier": round(
                    multiplier, 2
                ),

                "consecutive_spike_windows": (
                    self.consecutive_spikes
                ),

                "tcp_syn_packets": syn_packets,

                "tcp_syn_ratio": round(
                    syn_ratio, 3
                ),

                "destination_syn_packets": (
                    suspicious_destination[
                        "syn_packets"
                    ]
                ),

                "destination_concentration": round(
                    destination_concentration, 3
                ),

                "destination_ip": destination_ip,

                "unique_source_ips": (
                    unique_source_ips
                ),

                "description": (
                    "A sustained TCP SYN traffic spike "
                    "involving multiple unique source IP "
                    "addresses was observed toward "
                    f"{destination_ip}. "
                    f"Observed SYN sources: "
                    f"{unique_source_ips}. "
                    f"Traffic rate: {pps:.2f} packets/sec. "
                    f"Baseline: {baseline:.2f} packets/sec. "
                    f"Increase: {multiplier:.2f}x. "
                    f"Severity: {severity}. "
                    "Further investigation is required."
                ),
            }

            print(
                "[DISTRIBUTED ALERT] "
                "Possible distributed SYN spike detected | "
                f"Destination={destination_ip} | "
                f"Sources={unique_source_ips} | "
                f"PPS={pps:.1f} | "
                f"Severity={severity} | "
                f"Incident={incident['id']}",
                flush=True
            )

            return alert
