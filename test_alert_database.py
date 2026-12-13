
from datetime import datetime

from backend.database.alert_database import AlertDatabase


db = AlertDatabase()

test_alert = {
    "timestamp": datetime.now().isoformat(timespec="seconds"),
    "threat_type": "DATABASE_TEST",
    "severity": "LOW",
    "classification": "TEST",
    "source_ip": "192.168.56.10",
    "destination_ip": "192.168.56.1",
    "interface": "VirtualBox Host-Only Ethernet Adapter",
    "description": "Testing SQLite alert persistence"
}

alert_id = db.save_alert(test_alert)

print("Database created successfully!")
print("Saved alert ID:", alert_id)
print("Total stored alerts:", db.count_alerts())
print("Latest saved alert:", db.get_alerts(limit=1))
