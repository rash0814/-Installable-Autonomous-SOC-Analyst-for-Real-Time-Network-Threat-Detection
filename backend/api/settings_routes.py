
from pathlib import Path

from fastapi import APIRouter

from backend.api.traffic_service import (
    traffic_service,
    INTERFACE_NAMES,
    MAX_PACKETS,
    MAX_ALERTS,
    MAX_ML_RESULTS,
    STATISTICS_INTERVAL,
)
from backend.database.alert_database import DATABASE_PATH

router = APIRouter(
    prefix="/api/settings",
    tags=["Settings"],
)


@router.get("/overview")
def get_settings_overview():
    status = traffic_service.get_status()

    return {
        "application": {
            "name": "Autonomous SOC Analyst",
            "api_version": "1.2.0",
            "monitoring_mode": "Near real-time",
            "response_mode": "Manual firewall response",
        },
        "monitoring": status,
        "configuration": {
            "interfaces": INTERFACE_NAMES,
            "statistics_interval_seconds": STATISTICS_INTERVAL,
            "packet_buffer_limit": MAX_PACKETS,
            "alert_buffer_limit": MAX_ALERTS,
            "ml_result_buffer_limit": MAX_ML_RESULTS,
        },
        "detectors": [
            {
                "name": "Port Scan",
                "method": "Rule-based",
                "settings": {
                    "Port threshold": 20,
                    "Time window (seconds)": 10,
                    "Cooldown (seconds)": 60,
                },
            },
            {
                "name": "ARP Spoofing",
                "method": "Rule-based",
                "settings": {
                    "Conflict threshold": 3,
                    "Time window (seconds)": 10,
                    "Cooldown (seconds)": 60,
                },
            },
            {
                "name": "DNS Flood",
                "method": "Rule-based",
                "settings": {
                    "Query threshold": 100,
                    "Unique domain threshold": 30,
                    "Repeated query threshold": 70,
                    "Time window (seconds)": 10,
                    "Cooldown (seconds)": 60,
                },
            },
            {
                "name": "Traffic Spike",
                "method": "Rule-based",
                "settings": {
                    "Baseline window (seconds)": 60,
                    "Minimum baseline samples": 20,
                    "Spike multiplier": 5.0,
                    "Minimum packets/second": 300,
                    "Consecutive windows": 3,
                    "Cooldown (seconds)": 60,
                },
            },
            {
                "name": "Distributed Traffic Spike",
                "method": "Rule-based",
                "settings": {
                    "Baseline window (seconds)": 60,
                    "Minimum baseline samples": 20,
                    "Minimum packets/second": 300,
                    "Spike multiplier": 5.0,
                    "Minimum source IPs": 3,
                    "Minimum SYN packets": 50,
                    "Minimum SYN ratio": 0.5,
                    "Minimum destination concentration": 0.6,
                    "Consecutive windows": 3,
                    "Cooldown (seconds)": 60,
                },
            },
            {
                "name": "SSH Brute Force",
                "method": "Authentication log analysis",
                "settings": {
                    "Collector host": "192.168.56.10",
                    "Collector username": "kali",
                    "Polling interval (seconds)": 5,
                    "Detection thresholds": "Managed by SSH collector",
                },
            },
            {
                "name": "Network Flow Classification",
                "method": "Machine Learning",
                "settings": {
                    "Model": "Random Forest",
                    "Classification": "Binary",
                    "Predictions": "Provisional",
                    "Flow idle timeout (seconds)": 15,
                    "Maximum active flows": 10000,
                },
            },
        ],
        "database": {
            "alert_database_available": Path(
                DATABASE_PATH
            ).is_file(),
            "stored_alerts": status.get(
                "stored_alerts", 0
            ),
        },
        "notes": {
            "configuration": (
                "Displayed configuration is read-only."
            ),
            "ssh_status": (
                "SSH collector health is not independently "
                "verified by this endpoint."
            ),
            "firewall": (
                "Firewall actions require explicit analyst "
                "approval. No automatic blocking."
            ),
        },
    }
