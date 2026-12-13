
from collections import Counter, defaultdict
from threading import Lock
import time

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP


class TrafficStatistics:
    """Collect live network statistics in one-second windows."""

    def __init__(self):
        self.lock = Lock()
        self.reset()

    def reset(self):
        """Reset counters for a new measurement window."""

        self.window_start = time.monotonic()

        self.total_packets = 0
        self.total_bytes = 0

        self.protocol_counts = Counter()

        self.incoming_bytes = 0
        self.outgoing_bytes = 0

        self.source_ips = set()
        self.destination_ips = set()

        # Additional traffic analysis features
        self.source_packet_counts = Counter()
        self.source_byte_counts = Counter()

        self.destination_packet_counts = Counter()
        self.destination_byte_counts = Counter()

        self.source_destination_pairs = defaultdict(set)

        self.tcp_syn_packets = 0
        self.udp_bytes = 0

        # Track TCP SYN traffic separately for distributed detection
        self.syn_source_destination_pairs = defaultdict(set)
        self.syn_destination_packet_counts = Counter()

    def process_packet(self, packet, local_ip):
        """Update counters using a real captured packet."""

        with self.lock:
            packet_size = len(packet)

            self.total_packets += 1
            self.total_bytes += packet_size

            source = None
            destination = None

            if IP in packet:
                source = packet[IP].src
                destination = packet[IP].dst

            elif IPv6 in packet:
                source = packet[IPv6].src
                destination = packet[IPv6].dst

            elif ARP in packet:
                source = packet[ARP].psrc
                destination = packet[ARP].pdst

            if TCP in packet:
                protocol = "TCP"

                flags = int(packet[TCP].flags)

                if (flags & 0x02) and not (flags & 0x10):
                    self.tcp_syn_packets += 1

                    if source and destination:
                        self.syn_source_destination_pairs[destination].add(source)
                        self.syn_destination_packet_counts[destination] += 1

                    

            elif UDP in packet:
                protocol = "UDP"
                self.udp_bytes += packet_size

            elif ARP in packet:
                protocol = "ARP"

            else:
                protocol = "OTHER"

            self.protocol_counts[protocol] += 1

            if source:
                self.source_ips.add(source)
                self.source_packet_counts[source] += 1
                self.source_byte_counts[source] += packet_size

            if destination:
                self.destination_ips.add(destination)
                self.destination_packet_counts[destination] += 1
                self.destination_byte_counts[destination] += packet_size

            if source and destination:
                self.source_destination_pairs[destination].add(source)

            if destination == local_ip:
                self.incoming_bytes += packet_size

            elif source == local_ip:
                self.outgoing_bytes += packet_size

    def get_statistics(self):
        """Return statistics and begin a new measurement window."""

        with self.lock:
            elapsed = max(
                time.monotonic() - self.window_start,
                0.001
            )

            top_sources = [
                {
                    "ip": ip,
                    "packets": count,
                    "bytes": self.source_byte_counts[ip],
                    "packets_per_second": round(
                        count / elapsed, 2
                    )
                }
                for ip, count in self.source_packet_counts.most_common(10)
            ]

            top_destinations = [
                {
                    "ip": ip,
                    "packets": count,
                    "bytes": self.destination_byte_counts[ip],
                    "unique_sources": len(
                        self.source_destination_pairs[ip]
                    ),
                    "packets_per_second": round(
                        count / elapsed, 2
                    )
                }
                for ip, count in self.destination_packet_counts.most_common(10)
            ]


            # SYN-specific destination statistics
            syn_destinations = [
                {
                    "ip": ip,
                    "syn_packets": count,
                    "unique_syn_sources": len(
                        self.syn_source_destination_pairs[ip]
                    ),
                    "syn_packets_per_second": round(
                        count / elapsed, 2
                    )
                }
                for ip, count in
                self.syn_destination_packet_counts.most_common(10)
            ]


            stats = {
                # Existing fields used by frontend
                "packets_per_second": round(
                    self.total_packets / elapsed, 2
                ),
                "bandwidth_mbps": round(
                    (self.total_bytes * 8) / elapsed / 1_000_000,
                    3
                ),
                "total_packets": self.total_packets,
                "tcp_packets": self.protocol_counts["TCP"],
                "udp_packets": self.protocol_counts["UDP"],
                "arp_packets": self.protocol_counts["ARP"],
                "other_packets": self.protocol_counts["OTHER"],
                "incoming_bytes": self.incoming_bytes,
                "outgoing_bytes": self.outgoing_bytes,
                "unique_source_ips": len(self.source_ips),
                "unique_destination_ips": len(
                    self.destination_ips
                ),
                "window_seconds": round(elapsed, 3),

                # New traffic analysis features
                "total_bytes": self.total_bytes,
                "bytes_per_second": round(
                    self.total_bytes / elapsed, 2
                ),
                "tcp_syn_packets": self.tcp_syn_packets,
                "udp_bytes": self.udp_bytes,
                "top_sources": top_sources,
                "top_destinations": top_destinations,
                "syn_destinations": syn_destinations
            }

            self.reset()
            return stats
