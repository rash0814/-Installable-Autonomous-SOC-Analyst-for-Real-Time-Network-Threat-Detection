
from collections import Counter, deque
from datetime import datetime
from threading import Event, Lock, Thread
import time

from scapy.all import sniff, conf, IP, IPv6, TCP, UDP, ARP, ICMP

from backend.capture.traffic_statistics import TrafficStatistics
from backend.detection.port_scan_detector import PortScanDetector
from backend.detection.traffic_spike_detector import TrafficSpikeDetector
from backend.detection.distributed_spike_detector import DistributedSpikeDetector
from backend.database.alert_database import AlertDatabase
from backend.detection.arp_spoof_detector import ARPSpoofDetector
from backend.detection.dns_flood_detector import DNSFloodDetector

from backend.ml.flow_extractor import FlowExtractor
from backend.ml.ml_detector import MLDetector


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

INTERFACE_NAMES = [
    "Realtek RTL8822CE 802.11ac PCIe Adapter",
    "VirtualBox Host-Only Ethernet Adapter",
]

MAX_PACKETS = 500
MAX_ALERTS = 200
MAX_ML_RESULTS = 200

STATISTICS_INTERVAL = 1.0


class LiveTrafficService:

    def __init__(self):

        # LIVE NETWORK STATISTICS
        self.statistics = TrafficStatistics()

        # MACHINE LEARNING
        self.flow_extractor = FlowExtractor(
            idle_timeout=15.0,
            max_flows=10000
        )

        self.ml_detector = MLDetector()
        self.ml_results = deque(maxlen=MAX_ML_RESULTS)

        # PACKETS AND ALERTS
        self.packets = deque(maxlen=MAX_PACKETS)
        self.alerts = deque(maxlen=MAX_ALERTS)
        self.alert_database = AlertDatabase()

        # RULE-BASED DETECTORS
        self.port_scan_detector = PortScanDetector(
            port_threshold=20,
            time_window=10,
            cooldown=60
        )

        self.arp_spoof_detector = ARPSpoofDetector(
            conflict_threshold=3,
            time_window=10,
            cooldown=60
        )

        self.dns_flood_detector = DNSFloodDetector(
            time_window=10,
            query_threshold=100,
            unique_domain_threshold=30,
            repeated_query_threshold=70,
            cooldown=60
        )

        self.traffic_spike_detector = TrafficSpikeDetector(
            baseline_window=60,
            minimum_baseline_samples=20,
            spike_multiplier=5.0,
            minimum_packets_per_second=300,
            consecutive_windows=3,
            cooldown=60
        )

        self.distributed_spike_detector = DistributedSpikeDetector(
            baseline_window=60,
            minimum_baseline_samples=20,
            minimum_packets_per_second=300,
            spike_multiplier=5.0,
            minimum_source_ips=3,
            minimum_syn_packets=50,
            minimum_syn_ratio=0.5,
            minimum_destination_concentration=0.6,
            consecutive_windows=3,
            cooldown=60
        )

        # THREAD MANAGEMENT
        self.lock = Lock()
        self.stop_event = Event()

        self.capture_threads = {}
        self.statistics_thread = None

        self.running_interfaces = set()
        self.interface_errors = {}
        self.interface_ips = {}

        # NEW: Track actual source/destination packet counts.
        self.source_destination_counts = Counter()

        self.latest_statistics = self.statistics.get_statistics()
        self.latest_statistics["timestamp"] = None

    # --------------------------------------------------
    # SAVE SECURITY ALERT
    # --------------------------------------------------

    def save_security_alert(self, alert):

        alert_id = self.alert_database.save_alert(alert)

        stored_alert = alert.copy()
        stored_alert["id"] = alert_id

        with self.lock:
            self.alerts.append(stored_alert)

        return stored_alert

    # --------------------------------------------------
    # PROCESS REAL NETWORK PACKETS
    # --------------------------------------------------

    def process_packet(self, packet, interface_name):

        local_ip = self.interface_ips.get(interface_name)

        self.statistics.process_packet(packet, local_ip)

        # ML FLOW EXTRACTION
        try:
            completed_flows = self.flow_extractor.process_packet(
                packet,
                interface=interface_name
            )

            self._classify_completed_flows(completed_flows)

        except Exception as error:
            print(f"[ML PROCESSING ERROR] {error}")

        # EXTRACT PACKET INFORMATION
        source_ip = "-"
        destination_ip = "-"
        source_port = None
        destination_port = None
        protocol = "OTHER"

        if IP in packet:
            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

        elif IPv6 in packet:
            source_ip = packet[IPv6].src
            destination_ip = packet[IPv6].dst

        elif ARP in packet:
            source_ip = packet[ARP].psrc
            destination_ip = packet[ARP].pdst

        if TCP in packet:
            protocol = "TCP"
            source_port = int(packet[TCP].sport)
            destination_port = int(packet[TCP].dport)

        elif UDP in packet:
            protocol = "UDP"
            source_port = int(packet[UDP].sport)
            destination_port = int(packet[UDP].dport)

        elif ICMP in packet:
            protocol = "ICMP"

        elif ARP in packet:
            protocol = "ARP"

        packet_data = {
            "timestamp": datetime.fromtimestamp(
                float(packet.time)
            ).isoformat(timespec="milliseconds"),
            "interface": interface_name,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "size_bytes": len(packet)
        }

        with self.lock:
            self.packets.append(packet_data)

            # NEW: Record source IP for traffic spike analysis.
            if IP in packet or IPv6 in packet:
                key = (
                    str(source_ip),
                    str(destination_ip)
                )
                self.source_destination_counts[key] += 1

        # PORT SCAN DETECTION
        try:
            alert = self.port_scan_detector.process_packet(
                packet
            )

            if alert is not None:
                alert["interface"] = interface_name
                self.save_security_alert(alert)

                print(
                    "[PORT SCAN DETECTION] "
                    f"Interface={interface_name} | "
                    f"Source={alert['source_ip']} | "
                    f"Destination={alert['destination_ip']} | "
                    f"Unique Ports={alert['unique_ports']} | "
                    f"Severity={alert['severity']}"
                )

        except Exception as error:
            print(
                f"[PORT SCAN DETECTION ERROR] {error}"
            )

        # ARP SPOOFING DETECTION
        if ARP in packet:
            try:
                alert = self.arp_spoof_detector.process_packet(
                    packet
                )

                if alert is not None:
                    alert["interface"] = interface_name
                    self.save_security_alert(alert)

                    print(
                        "[ARP SPOOFING DETECTION] "
                        f"Interface={interface_name} | "
                        f"IP={alert['source_ip']} | "
                        f"Previous MAC={alert['previous_mac']} | "
                        f"Observed MAC={alert['observed_mac']} | "
                        f"Conflicts={alert['conflict_count']}"
                    )

            except Exception as error:
                print(
                    f"[ARP SPOOFING DETECTION ERROR] {error}"
                )

        # DNS FLOOD DETECTION
        try:
            alert = self.dns_flood_detector.process_packet(
                packet,
                interface_name=interface_name
            )

            if alert is not None:
                self.save_security_alert(alert)

                print(
                    "[DNS FLOOD DETECTION] "
                    f"Interface={interface_name} | "
                    f"Source={alert['source_ip']} | "
                    f"Destination={alert['destination_ip']} | "
                    f"Queries={alert['query_count']} | "
                    f"Unique Domains={alert['unique_domains']} | "
                    f"Severity={alert['severity']}"
                )

        except Exception as error:
            print(
                f"[DNS FLOOD DETECTION ERROR] {error}"
            )

    # --------------------------------------------------
    # ML FLOW CLASSIFICATION
    # --------------------------------------------------

    def _classify_completed_flows(self, flows):

        for flow in flows:
            try:
                features = flow.extract_features()

                # Existing ML debug information.
                if (
                    flow.interface
                    == "VirtualBox Host-Only Ethernet Adapter"
                    and flow.source_ip == "192.168.56.10"
                ):
                    print(
                        "[ML FLOW DEBUG] "
                        f"Source={flow.source_ip}:"
                        f"{flow.source_port} | "
                        f"Destination={flow.destination_ip}:"
                        f"{flow.destination_port} | "
                        f"Packets="
                        f"{len(flow.forward_lengths) + len(flow.backward_lengths)} | "
                        f"SYN={flow.syn_count} | "
                        f"ACK={flow.ack_count} | "
                        f"Features={features.tolist()}"
                    )

                prediction = self.ml_detector.predict(
                    features
                )

                ml_result = {
                    "timestamp": datetime.now().isoformat(
                        timespec="seconds"
                    ),
                    "interface": flow.interface,
                    "source_ip": flow.source_ip,
                    "source_port": flow.source_port,
                    "destination_ip": flow.destination_ip,
                    "destination_port": flow.destination_port,
                    "protocol": (
                        "TCP"
                        if flow.protocol == 6
                        else "UDP"
                    ),
                    **prediction,
                    "provisional": True
                }

                with self.lock:
                    self.ml_results.append(ml_result)

                print(
                    "[LIVE ML - PROVISIONAL] "
                    f"Label={prediction['label']} | "
                    f"Source={flow.source_ip} | "
                    f"Destination={flow.destination_ip} | "
                    f"Probability="
                    f"{prediction['attack_probability']}"
                )

            except Exception as error:
                print(
                    f"[ML FLOW CLASSIFICATION ERROR] {error}"
                )

    # --------------------------------------------------
    # CAPTURE REAL NETWORK TRAFFIC
    # --------------------------------------------------

    def capture_loop(self, interface_name):

        try:
            interface = conf.ifaces.dev_from_name(
                interface_name
            )

            with self.lock:
                self.interface_ips[interface_name] = interface.ip
                self.running_interfaces.add(interface_name)
                self.interface_errors.pop(
                    interface_name, None
                )

            print(
                f"[CAPTURE STARTED] "
                f"{interface_name} ({interface.ip})"
            )

            while not self.stop_event.is_set():
                sniff(
                    iface=interface,
                    prn=lambda packet: self.process_packet(
                        packet,
                        interface_name
                    ),
                    store=False,
                    timeout=1
                )

        except Exception as error:
            with self.lock:
                self.interface_errors[interface_name] = str(error)

            print(
                f"[CAPTURE ERROR] "
                f"{interface_name}: {error}"
            )

        finally:
            with self.lock:
                self.running_interfaces.discard(
                    interface_name
                )

            print(
                f"[CAPTURE STOPPED] {interface_name}"
            )

    # --------------------------------------------------
    # LIVE STATISTICS + ML TIMEOUT
    # --------------------------------------------------

    def statistics_loop(self):

        while not self.stop_event.wait(
            STATISTICS_INTERVAL
        ):

            # EXPIRE COMPLETED ML FLOWS
            try:
                expired_flows = self.flow_extractor.expire_flows(
                    now=time.time()
                )

                self._classify_completed_flows(
                    expired_flows
                )

            except Exception as error:
                print(
                    f"[ML TIMEOUT PROCESSING ERROR] {error}"
                )

            snapshot = self.statistics.get_statistics()

            snapshot["timestamp"] = datetime.now().isoformat(
                timespec="seconds"
            )

            # ------------------------------------------
            # NEW: SOURCE IP ATTRIBUTION
            # ------------------------------------------

            # Read counts and reset for next interval.
            with self.lock:
                source_counts = self.source_destination_counts
                self.source_destination_counts = Counter()

            top_destinations = snapshot.get(
                "top_destinations", []
            )

            top_destination_ip = (
                top_destinations[0].get("ip")
                if top_destinations
                else None
            )

            matching_sources = Counter()

            for (src_ip, dst_ip), count in source_counts.items():
                if dst_ip == top_destination_ip:
                    matching_sources[src_ip] += count

            snapshot["top_sources_for_destination"] = [
                {
                    "ip": ip,
                    "packets": count
                }
                for ip, count in matching_sources.most_common(10)
            ]

            snapshot["dominant_source_ip"] = (
                matching_sources.most_common(1)[0][0]
                if matching_sources
                else None
            )

            # ------------------------------------------
            # HIGH-VOLUME TRAFFIC SPIKE
            # ------------------------------------------

            try:
                alert = (
                    self.traffic_spike_detector
                    .process_statistics(snapshot)
                )

                if alert is not None:
                    alert["interface"] = (
                        "Combined Network Traffic"
                    )

                    self.save_security_alert(alert)

                    print(
                        "[TRAFFIC SPIKE DETECTION] "
                        f"Rate={alert['packets_per_second']} PPS | "
                        f"Baseline="
                        f"{alert['baseline_packets_per_second']} PPS | "
                        f"Source={alert.get('source_ip')} | "
                        f"Destination={alert['destination_ip']} | "
                        f"Severity={alert['severity']}"
                    )

            except Exception as error:
                print(
                    f"[TRAFFIC SPIKE DETECTION ERROR] {error}"
                )

            # Update dashboard statistics.
            with self.lock:
                self.latest_statistics = snapshot

            # ------------------------------------------
            # DISTRIBUTED TRAFFIC SPIKE
            # ------------------------------------------

            try:
                alert = (
                    self.distributed_spike_detector
                    .process_statistics(snapshot)
                )

                if alert is not None:
                    alert["interface"] = (
                        "Combined Network Traffic"
                    )

                    self.save_security_alert(alert)

                    print(
                        "[DISTRIBUTED SPIKE DETECTION] "
                        f"Destination={alert['destination_ip']} | "
                        f"Sources={alert['unique_source_ips']} | "
                        f"Rate={alert['packets_per_second']} PPS | "
                        f"Severity={alert['severity']}"
                    )

            except Exception as error:
                print(
                    f"[DISTRIBUTED SPIKE DETECTION ERROR] {error}"
                )

    # --------------------------------------------------
    # START MONITORING
    # --------------------------------------------------

    def start(self):

        with self.lock:

            if any(
                thread.is_alive()
                for thread in self.capture_threads.values()
            ):
                return

            self.stop_event.clear()

            self.interface_errors.clear()
            self.running_interfaces.clear()

            self.capture_threads = {}

            for interface_name in INTERFACE_NAMES:

                thread = Thread(
                    target=self.capture_loop,
                    args=(interface_name,),
                    daemon=True
                )

                self.capture_threads[interface_name] = thread

            self.statistics_thread = Thread(
                target=self.statistics_loop,
                daemon=True
            )

            for thread in self.capture_threads.values():
                thread.start()

            self.statistics_thread.start()

    # --------------------------------------------------
    # STOP MONITORING
    # --------------------------------------------------

    def stop(self):

        self.stop_event.set()

        for thread in self.capture_threads.values():
            if thread.is_alive():
                thread.join(timeout=3)

        if (
            self.statistics_thread
            and self.statistics_thread.is_alive()
        ):
            self.statistics_thread.join(timeout=3)

    # --------------------------------------------------
    # GET CAPTURED PACKETS
    # --------------------------------------------------

    def get_packets(self):

        with self.lock:
            return list(reversed(self.packets))

    # --------------------------------------------------
    # GET LIVE STATISTICS
    # --------------------------------------------------

    def get_statistics(self):

        with self.lock:
            return self.latest_statistics.copy()

    # --------------------------------------------------
    # GET SECURITY ALERTS
    # --------------------------------------------------

    def get_alerts(self):

        return self.alert_database.get_alerts(
            limit=200
        )

    # --------------------------------------------------
    # GET ML RESULTS
    # --------------------------------------------------

    def get_ml_results(self):

        with self.lock:
            return list(reversed(self.ml_results))

    # --------------------------------------------------
    # HYBRID THREAT DETECTION
    # --------------------------------------------------

    def get_hybrid_threats(self):

        events = []

        rule_alerts = self.get_alerts()

        for alert in rule_alerts:
            events.append({
                "timestamp": alert.get("timestamp"),
                "source_ip": alert.get("source_ip", "-"),
                "destination_ip": alert.get(
                    "destination_ip", "-"
                ),
                "threat_type": alert.get(
                    "threat_type", "Unknown Threat"
                ),
                "detection_method": "RULE-BASED",
                "status": "ATTACK DETECTED",
                "severity": alert.get(
                    "severity", "MEDIUM"
                ),
                "ml_probability": None,
            })

        for result in self.get_ml_results():

            if result.get("label") != "ATTACK":
                continue

            events.append({
                "timestamp": result.get("timestamp"),
                "source_ip": result.get("source_ip", "-"),
                "destination_ip": result.get(
                    "destination_ip", "-"
                ),
                "threat_type": "ML Network Traffic Anomaly",
                "detection_method": "ML-PROVISIONAL",
                "status": "ATTACK DETECTED",
                "severity": "UNVERIFIED",
                "ml_probability": result.get(
                    "attack_probability"
                ),
            })

        events.sort(
            key=lambda item: str(
                item.get("timestamp") or ""
            ),
            reverse=True
        )

        return {
            "status": (
                "DETECTED THREATS"
                if events
                else "NO DETECTED THREATS"
            ),
            "total_threats": len(events),
            "rule_based_count": sum(
                1 for item in events
                if item["detection_method"] == "RULE-BASED"
            ),
            "ml_attack_count": sum(
                1 for item in events
                if item["detection_method"] == "ML-PROVISIONAL"
            ),
            "events": events[:200],
        }

    # --------------------------------------------------
    # GET MONITORING STATUS
    # --------------------------------------------------

    def get_status(self):

        with self.lock:

            active_interfaces = list(
                self.running_interfaces
            )

            return {
                "running": len(active_interfaces) > 0,

                "interface": ", ".join(
                    active_interfaces
                ),

                "local_ip": ", ".join(
                    self.interface_ips.get(name, "")
                    for name in active_interfaces
                ),

                "interfaces": {
                    name: {
                        "running": (
                            name in self.running_interfaces
                        ),
                        "local_ip": (
                            self.interface_ips.get(name)
                        ),
                        "error": (
                            self.interface_errors.get(name)
                        )
                    }
                    for name in INTERFACE_NAMES
                },

                "error": (
                    "; ".join(
                        self.interface_errors.values()
                    )
                    if self.interface_errors
                    else None
                ),

                "stored_packets": len(self.packets),

                "stored_alerts": (
                    self.alert_database.count_alerts()
                )
            }


# --------------------------------------------------
# SHARED SERVICE INSTANCE
# --------------------------------------------------

traffic_service = LiveTrafficService()
