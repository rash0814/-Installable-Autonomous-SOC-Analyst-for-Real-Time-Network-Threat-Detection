
from datetime import datetime
from threading import Event, Thread

from scapy.all import (
    sniff, conf, IP, IPv6, TCP, UDP, ARP
)

from backend.capture.traffic_statistics import TrafficStatistics


INTERFACE_NAME = "Wi-Fi"
REPORT_INTERVAL = 1.0

# Show packet details and statistics together
SHOW_LIVE_PACKETS = True


def display_packet(packet):
    """Display source, destination, protocol and ports."""

    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%H:%M:%S.%f")[:-3]

    source_ip = "-"
    destination_ip = "-"
    source_port = "-"
    destination_port = "-"
    protocol = "OTHER"

    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        protocol = "IP"

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst
        protocol = "IPv6"

    elif ARP in packet:
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst
        protocol = "ARP"

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    print(
        f"[PACKET] {timestamp} | "
        f"{protocol:<5} | "
        f"SRC: {source_ip}:{source_port} | "
        f"DST: {destination_ip}:{destination_port} | "
        f"SIZE: {len(packet)} B"
    )


def display_statistics(stats):
    """Display traffic statistics every second."""

    print(
        "\n[STATISTICS] "
        f"PPS: {stats['packets_per_second']:.2f} | "
        f"Mbps: {stats['bandwidth_mbps']:.3f} | "
        f"TCP: {stats['tcp_packets']} | "
        f"UDP: {stats['udp_packets']} | "
        f"ARP: {stats['arp_packets']} | "
        f"IN: {stats['incoming_bytes']} B | "
        f"OUT: {stats['outgoing_bytes']} B\n"
    )


def statistics_reporter(statistics, stop_event):
    """Report network statistics every second."""

    while not stop_event.wait(REPORT_INTERVAL):
        stats = statistics.get_statistics()
        display_statistics(stats)


def main():
    print("=" * 100)
    print("AUTONOMOUS SOC ANALYST - LIVE NETWORK MONITOR")
    print("=" * 100)

    try:
        interface = conf.ifaces.dev_from_name(INTERFACE_NAME)

    except (ValueError, KeyError):
        print(f"ERROR: Interface '{INTERFACE_NAME}' not found.")
        return

    local_ip = interface.ip

    print(f"Interface : {interface.name}")
    print(f"Adapter   : {interface.description}")
    print(f"Local IP  : {local_ip}")
    print("Mode      : Live Packet Capture + Statistics")
    print("Press Ctrl+C to stop.")
    print("-" * 100)

    statistics = TrafficStatistics()
    stop_event = Event()

    reporter = Thread(
        target=statistics_reporter,
        args=(statistics, stop_event),
        daemon=True
    )

    reporter.start()

    def process_packet(packet):
        statistics.process_packet(packet, local_ip)

        if SHOW_LIVE_PACKETS:
            display_packet(packet)

    try:
        sniff(
            iface=interface,
            prn=process_packet,
            store=False,
            stop_filter=lambda packet: stop_event.is_set()
        )

    except KeyboardInterrupt:
        print("\nStopping network monitoring...")

    except Exception as error:
        print(f"\nCapture error: {error}")

    finally:
        stop_event.set()
        reporter.join(timeout=2)
        print("Network monitoring stopped.")


if __name__ == "__main__":
    main()
