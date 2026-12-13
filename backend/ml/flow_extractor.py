
from collections import OrderedDict
from dataclasses import dataclass, field
from threading import Lock
import math

import numpy as np
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6


FEATURE_NAMES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Min Packet Length",
    "Max Packet Length",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "SYN Flag Count",
    "ACK Flag Count",
]


@dataclass
class Flow:
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: int
    interface: str
    start_time: float
    last_time: float

    forward_lengths: list = field(default_factory=list)
    backward_lengths: list = field(default_factory=list)
    timestamps: list = field(default_factory=list)

    syn_count: int = 0
    ack_count: int = 0

    def add_packet(self, timestamp, length, forward, flags=0):
        self.last_time = max(self.last_time, timestamp)
        self.timestamps.append(timestamp)

        if forward:
            self.forward_lengths.append(length)
        else:
            self.backward_lengths.append(length)

        if flags & 0x02:
            self.syn_count += 1

        if flags & 0x10:
            self.ack_count += 1

    def extract_features(self):
        lengths = self.forward_lengths + self.backward_lengths
        duration_us = max(
            (self.last_time - self.start_time) * 1_000_000,
            0.0,
        )

        packet_count = len(lengths)
        total_bytes = sum(lengths)

        forward_count = len(self.forward_lengths)
        backward_count = len(self.backward_lengths)

        forward_bytes = sum(self.forward_lengths)
        backward_bytes = sum(self.backward_lengths)

        timestamps = sorted(self.timestamps)
        iats_us = [
            (timestamps[i] - timestamps[i - 1]) * 1_000_000
            for i in range(1, len(timestamps))
        ]

        # Avoid division by zero for single-packet flows.
        duration_seconds = duration_us / 1_000_000
        bytes_per_second = (
            total_bytes / duration_seconds
            if duration_seconds > 0 else 0.0
        )
        packets_per_second = (
            packet_count / duration_seconds
            if duration_seconds > 0 else 0.0
        )

        values = [
            self.destination_port,
            duration_us,
            forward_count,
            backward_count,
            forward_bytes,
            backward_bytes,
            (
                forward_bytes / forward_count
                if forward_count else 0.0
            ),
            (
                backward_bytes / backward_count
                if backward_count else 0.0
            ),
            min(lengths) if lengths else 0.0,
            max(lengths) if lengths else 0.0,
            bytes_per_second,
            packets_per_second,
            (
                sum(iats_us) / len(iats_us)
                if iats_us else 0.0
            ),
            (
                math.sqrt(
                    sum((x - sum(iats_us) / len(iats_us)) ** 2
                        for x in iats_us)
                    / (len(iats_us) - 1)
                )
                if len(iats_us) > 1 else 0.0
            ),
            self.syn_count,
            self.ack_count,
        ]

        return np.asarray(values, dtype=np.float32)


class FlowExtractor:
    """
    Build bidirectional TCP/UDP flows from captured packets.

    Initial offline implementation; CICFlowMeter feature
    compatibility has not yet been verified.
    """

    def __init__(self, idle_timeout=15.0, max_flows=10000):
        self.idle_timeout = idle_timeout
        self.max_flows = max_flows
        self.flows = OrderedDict()
        self.lock = Lock()

    def _packet_info(self, packet, interface):
        if IP in packet:
            source_ip = packet[IP].src
            destination_ip = packet[IP].dst
        elif IPv6 in packet:
            source_ip = packet[IPv6].src
            destination_ip = packet[IPv6].dst
        else:
            return None

        if TCP in packet:
            transport = packet[TCP]
            protocol = 6
            flags = int(transport.flags)
        elif UDP in packet:
            transport = packet[UDP]
            protocol = 17
            flags = 0
        else:
            return None

        # TCP/UDP application payload length.
        # Provisional CICFlowMeter-style calculation.
        # Exact compatibility still requires validation.
        packet_length = len(bytes(transport.payload))
        return (
            source_ip,
            int(transport.sport),
            destination_ip,
            int(transport.dport),
            protocol,
            str(interface),
            float(packet.time),
            packet_length,
            flags,
        )

    def process_packet(self, packet, interface="unknown"):
        info = self._packet_info(packet, interface)
        if info is None:
            return []

        (
            source_ip, source_port,
            destination_ip, destination_port,
            protocol, interface,
            timestamp, length, flags,
        ) = info

        forward_key = (
            interface, protocol,
            source_ip, source_port,
            destination_ip, destination_port,
        )
        reverse_key = (
            interface, protocol,
            destination_ip, destination_port,
            source_ip, source_port,
        )

        completed = []

        with self.lock:
            if forward_key in self.flows:
                key = forward_key
                forward = True
            elif reverse_key in self.flows:
                key = reverse_key
                forward = False
            else:
                key = forward_key
                forward = True
                self.flows[key] = Flow(
                    source_ip=source_ip,
                    source_port=source_port,
                    destination_ip=destination_ip,
                    destination_port=destination_port,
                    protocol=protocol,
                    interface=interface,
                    start_time=timestamp,
                    last_time=timestamp,
                )

            flow = self.flows[key]
            flow.add_packet(timestamp, length, forward, flags)
            self.flows.move_to_end(key)

            # Finalize a TCP flow when a reset packet is observed.
            if protocol == 6 and (flags & 0x04):
                completed.append(self.flows.pop(key))

            # Bound memory usage.
            while len(self.flows) > self.max_flows:
                _, oldest = self.flows.popitem(last=False)
                completed.append(oldest)

        return completed

    def expire_flows(self, now):
        """Finalize flows idle for the configured timeout."""
        completed = []

        with self.lock:
            for key, flow in list(self.flows.items()):
                if now - flow.last_time >= self.idle_timeout:
                    completed.append(self.flows.pop(key))

        return completed

    def flush(self):
        """Finalize all active flows (useful for offline tests)."""
        with self.lock:
            completed = list(self.flows.values())
            self.flows.clear()

        return completed
