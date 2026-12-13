
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from threading import Lock


DATABASE_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "soc_alerts.db"
)


class AlertDatabase:

    def __init__(self, db_path=DATABASE_PATH):

        self.db_path = Path(db_path)

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.lock = Lock()
        self.initialize_database()

    def connect(self):

        connection = sqlite3.connect(
            str(self.db_path),
            timeout=10
        )

        connection.row_factory = sqlite3.Row

        return connection

    def initialize_database(self):

        with self.lock:

            with self.connect() as connection:

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        threat_type TEXT NOT NULL,
                        severity TEXT,
                        classification TEXT,
                        source_ip TEXT,
                        destination_ip TEXT,
                        interface TEXT,
                        alert_data TEXT NOT NULL,
                        created_at TEXT DEFAULT CURRENT_TIMESTAMP
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_alerts_timestamp
                    ON alerts(timestamp)
                """)

                # Upgrade existing databases safely.
                columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(alerts)"
                    )
                }

                if "incident_key" not in columns:

                    connection.execute("""
                        ALTER TABLE alerts
                        ADD COLUMN incident_key TEXT
                    """)

                connection.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS
                    idx_alerts_incident_key
                    ON alerts(incident_key)
                """)

                connection.commit()

    def save_alert(self, alert):

        alert_data = json.dumps(alert)

        with self.lock:

            with self.connect() as connection:

                incident_key = alert.get("incident_key")

                # Check whether this incident already exists.
                if incident_key:

                    existing = connection.execute(
                        """
                        SELECT id, timestamp, alert_data
                        FROM alerts
                        WHERE incident_key = ?
                        """,
                        (incident_key,)
                    ).fetchone()

                    if existing:

                        previous = json.loads(
                            existing["alert_data"]
                        )

                        alert = dict(alert)

                        # Preserve first detection timestamp.
                        alert["timestamp"] = previous.get(
                            "timestamp",
                            existing["timestamp"]
                        )

                        alert["last_updated"] = (
                            datetime.now().isoformat(
                                timespec="seconds"
                            )
                        )

                        # Update the existing alert row.
                        connection.execute(
                            """
                            UPDATE alerts
                            SET
                                severity = ?,
                                classification = ?,
                                source_ip = ?,
                                destination_ip = ?,
                                interface = ?,
                                alert_data = ?
                            WHERE id = ?
                            """,
                            (
                                alert.get("severity"),
                                alert.get("classification"),
                                alert.get("source_ip"),
                                alert.get("destination_ip"),
                                alert.get("interface"),
                                json.dumps(alert),
                                existing["id"]
                            )
                        )

                        connection.commit()

                        return existing["id"]

                # First alert for this incident.
                cursor = connection.execute(
                    """
                    INSERT INTO alerts (
                        timestamp,
                        threat_type,
                        severity,
                        classification,
                        source_ip,
                        destination_ip,
                        interface,
                        alert_data,
                        incident_key
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.get("timestamp", ""),
                        alert.get("threat_type", ""),
                        alert.get("severity"),
                        alert.get("classification"),
                        alert.get("source_ip"),
                        alert.get("destination_ip"),
                        alert.get("interface"),
                        alert_data,
                        incident_key
                    )
                )

                connection.commit()

                return cursor.lastrowid

    def get_alerts(self, limit=200):

        limit = max(1, min(int(limit), 1000))

        with self.lock:

            with self.connect() as connection:

                rows = connection.execute(
                    """
                    SELECT id, alert_data
                    FROM alerts
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,)
                ).fetchall()

        alerts = []

        for row in rows:

            alert = json.loads(
                row["alert_data"]
            )

            alert["id"] = row["id"]

            alerts.append(alert)

        return alerts

    def count_alerts(self):

        with self.lock:

            with self.connect() as connection:

                row = connection.execute(
                    """
                    SELECT COUNT(*) AS total
                    FROM alerts
                    """
                ).fetchone()

        return row["total"]
