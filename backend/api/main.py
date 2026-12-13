
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI, Query

from backend.api.traffic_service import traffic_service
from backend.collectors.ssh_log_collector import SSHLogCollector

from backend.api.firewall_routes import router as firewall_router
from fastapi.middleware.cors import CORSMiddleware
from backend.api.report_routes import router as report_router
from backend.api.settings_routes import router as settings_router

# --------------------------------------------------
# SSH AUTHENTICATION LOG COLLECTOR
# --------------------------------------------------

ssh_collector = SSHLogCollector(
    host="192.168.56.10",
    username="kali",
    polling_interval=5
)


# --------------------------------------------------
# APPLICATION LIFESPAN
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):

    # Start live network packet monitoring
    traffic_service.start()

    # Start SSH authentication log monitoring
    ssh_collector.start()

    try:
        yield

    finally:
        # Stop SSH log monitoring
        ssh_collector.stop()

        # Stop network packet monitoring
        traffic_service.stop()


# --------------------------------------------------
# FASTAPI APPLICATION
# --------------------------------------------------

app = FastAPI(
    title="Autonomous SOC Analyst API",
    description=(
        "Backend API for near real-time network, "
        "SSH security monitoring and ML flow classification"
    ),
    version="1.2.0",
    lifespan=lifespan
)



# --------------------------------------------------
# CORS CONFIGURATION
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)







app.include_router(firewall_router)
app.include_router(report_router)
app.include_router(settings_router)


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "application": "Autonomous SOC Analyst",
        "status": "running",
        "message": "SOC Analyst Backend API is active"
    }


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "SOC Analyst Backend",
        "timestamp": datetime.now().isoformat()
    }


# --------------------------------------------------
# NETWORK MONITORING STATUS
# --------------------------------------------------

@app.get("/api/traffic/status")
def traffic_status():
    return traffic_service.get_status()


# --------------------------------------------------
# LIVE CAPTURED PACKETS
# --------------------------------------------------

@app.get("/api/traffic/packets")
def live_packets(
    limit: int = Query(default=50, ge=1, le=500)
):
    packets = traffic_service.get_packets()

    return {
        "count": min(len(packets), limit),
        "packets": packets[:limit]
    }


# --------------------------------------------------
# LIVE NETWORK STATISTICS
# --------------------------------------------------

@app.get("/api/traffic/statistics")
def traffic_statistics():
    return traffic_service.get_statistics()


# --------------------------------------------------
# START NETWORK MONITORING
# --------------------------------------------------

@app.post("/api/traffic/start")
def start_monitoring():

    status = traffic_service.get_status()

    if status["running"]:
        return {
            "success": True,
            "message": "Monitoring is already running.",
            "status": status
        }

    traffic_service.start()

    return {
        "success": True,
        "message": "Monitoring start requested.",
        "status": traffic_service.get_status()
    }


# --------------------------------------------------
# STOP NETWORK MONITORING
# --------------------------------------------------

@app.post("/api/traffic/stop")
def stop_monitoring():

    traffic_service.stop()

    return {
        "success": True,
        "message": "Monitoring stopped.",
        "status": traffic_service.get_status()
    }


# --------------------------------------------------
# SECURITY ALERT HISTORY
# --------------------------------------------------

@app.get("/api/alerts")
def get_security_alerts():
    """Return stored network and SSH security alerts."""

    alerts = traffic_service.get_alerts()

    return {
        "total_alerts": len(alerts),
        "alerts": alerts
    }


# --------------------------------------------------
# LIVE MACHINE LEARNING PREDICTIONS
# --------------------------------------------------

@app.get("/api/ml-results")
def get_ml_results(
    limit: int = Query(default=50, ge=1, le=200)
):
    """
    Return recent provisional Random Forest
    network-flow classification results.
    """

    results = traffic_service.get_ml_results()

    selected_results = results[:limit]

    benign_count = sum(
        1 for result in selected_results
        if result["label"] == "BENIGN"
    )

    attack_count = sum(
        1 for result in selected_results
        if result["label"] == "ATTACK"
    )

    return {
        "status": "success",
        "model": "Random Forest",
        "classification": "Binary",
        "provisional": True,
        "total_results": len(selected_results),
        "benign_count": benign_count,
        "attack_count": attack_count,
        "results": selected_results
    }


# --------------------------------------------------
# HYBRID THREAT DETECTION
# --------------------------------------------------

@app.get("/api/hybrid-threats")
def get_hybrid_threats():
    """
    Combine all rule-based security alerts and
    actual Random Forest ATTACK predictions.

    Does not modify ML predictions.
    """

    return traffic_service.get_hybrid_threats()
