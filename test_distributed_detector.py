
from backend.detection.distributed_spike_detector import DistributedSpikeDetector

detector = DistributedSpikeDetector(
    minimum_baseline_samples=3,
    consecutive_windows=3
)

# Build a normal traffic baseline
for _ in range(3):
    detector.process_statistics({
        "packets_per_second": 50,
        "total_packets": 50,
        "tcp_syn_packets": 0,
        "syn_destinations": []
    })

# Simulate 3 consecutive suspicious traffic windows
for window in range(1, 4):
    snapshot = {
        "packets_per_second": 500,
        "total_packets": 500,
        "tcp_syn_packets": 450,
        "syn_destinations": [
            {
                "ip": "192.168.56.1",
                "syn_packets": 450,
                "unique_syn_sources": 3,
                "syn_packets_per_second": 450
            }
        ]
    }

    alert = detector.process_statistics(snapshot)

    print(f"Window {window}: {'ALERT' if alert else 'No alert'}")

    if alert:
        print("Threat:", alert["threat_type"])
        print("Destination:", alert["destination_ip"])
        print("Unique SYN sources:", alert["unique_source_ips"])



print("\n--- Counter Reset Test ---")

detector = DistributedSpikeDetector(
    minimum_baseline_samples=3,
    consecutive_windows=3
)

normal = {
    "packets_per_second": 50,
    "total_packets": 50,
    "tcp_syn_packets": 0,
    "syn_destinations": []
}

suspicious = {
    "packets_per_second": 500,
    "total_packets": 500,
    "tcp_syn_packets": 450,
    "syn_destinations": [
        {
            "ip": "192.168.56.1",
            "syn_packets": 450,
            "unique_syn_sources": 3
        }
    ]
}

for _ in range(3):
    detector.process_statistics(normal)

test_sequence = [
    ("Suspicious 1", suspicious),
    ("Suspicious 2", suspicious),
    ("Normal", normal),
    ("Suspicious 1 again", suspicious),
    ("Suspicious 2 again", suspicious),
    ("Suspicious 3 again", suspicious)
]

for label, snapshot in test_sequence:
    alert = detector.process_statistics(snapshot)
    print(f"{label}: {'ALERT' if alert else 'No alert'}")

