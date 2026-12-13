
from backend.detection.ssh_bruteforce_detector import SSHBruteForceDetector

detector = SSHBruteForceDetector(
    failed_attempt_threshold=5,
    time_window_minutes=10,
    cooldown_seconds=60
)

print("Testing SSH Brute-Force Detector...\n")

for attempt in range(1, 6):
    log_line = (
        "Failed password for kali from "
        f"192.168.56.1 port {50000 + attempt} ssh2"
    )

    alert = detector.process_log(log_line)

    print(f"Failed login attempt {attempt}")

    if alert:
        print("\nSSH BRUTE-FORCE ALERT DETECTED!")
        print("Threat Type:", alert["threat_type"])
        print("Source IP:", alert["source_ip"])
        print("Failed Attempts:", alert["failed_attempts"])
        print("Severity:", alert["severity"])
    else:
        print("No alert yet")

    print("-" * 40)
