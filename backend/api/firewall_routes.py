
import ctypes
import ipaddress
import json
import os
import sqlite3
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field


router = APIRouter(
    prefix="/api/firewall",
    tags=["Firewall Response"]
)

DB_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "firewall_responses.db"
)

RULE_PREFIX = "AutonomousSOC-Block-"


class FirewallAction(BaseModel):
    ip: str = Field(min_length=1, max_length=45)
    alert_id: int | None = None


# --------------------------------------------------
# ADMINISTRATOR CHECK
# --------------------------------------------------

def _admin():
    return (
        os.name == "nt"
        and bool(ctypes.windll.shell32.IsUserAnAdmin())
    )


# --------------------------------------------------
# POWERSHELL EXECUTION
# --------------------------------------------------

def _ps(script: str):
    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script
        ],
        capture_output=True,
        text=True,
        timeout=20,
        creationflags=getattr(
            subprocess,
            "CREATE_NO_WINDOW",
            0
        )
    )

    if result.returncode != 0:
        raise RuntimeError(
            (
                result.stderr
                or result.stdout
                or "PowerShell failed"
            ).strip()
        )

    return result.stdout.strip()


# --------------------------------------------------
# SQLITE DATABASE
# --------------------------------------------------

def _init_db():
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with sqlite3.connect(DB_PATH) as con:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                rule_name TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        con.execute(
            """
            CREATE TABLE IF NOT EXISTS firewall_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                ip TEXT NOT NULL,
                alert_id INTEGER,
                status TEXT NOT NULL,
                message TEXT NOT NULL
            )
            """
        )


def _log(action, ip, alert_id, status, message):
    with sqlite3.connect(DB_PATH) as con:
        con.execute(
            """
            INSERT INTO firewall_actions
            (timestamp, action, ip, alert_id, status, message)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                action,
                ip,
                alert_id,
                status,
                message
            )
        )


# --------------------------------------------------
# IP VALIDATION
# --------------------------------------------------

def _validate_ip(value):
    try:
        addr = ipaddress.ip_address(value.strip())

    except ValueError:
        raise HTTPException(
            400,
            "Invalid IP address."
        )

    if (
        addr.version != 4
        or (
            not addr.is_global
            and (
                addr.is_loopback
                or addr.is_multicast
                or addr.is_unspecified
                or addr.is_link_local
                or addr.is_reserved
            )
        )
    ):
        raise HTTPException(
            400,
            "Unsafe IP address for blocking."
        )

    if (
        addr.version == 4
        and (
            str(addr).endswith(".0")
            or str(addr).endswith(".255")
        )
    ):
        raise HTTPException(
            400,
            "Potential network or broadcast address is protected."
        )

    return str(addr)


# --------------------------------------------------
# PROTECT LOCAL IP ADDRESSES
# --------------------------------------------------

def _local_ips():
    script = (
        "@((Get-NetIPAddress -AddressFamily IPv4 "
        "-ErrorAction SilentlyContinue | "
        "Select-Object -ExpandProperty IPAddress); "
        "(Get-NetIPConfiguration "
        "-ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.IPv4DefaultGateway.NextHop })) "
        "| Where-Object { $_ } "
        "| ConvertTo-Json -Compress"
    )

    output = _ps(script)

    if not output:
        raise RuntimeError(
            "Could not verify protected network addresses."
        )

    value = json.loads(output)

    return set(
        value
        if isinstance(value, list)
        else [value]
    )


# --------------------------------------------------
# CHECK FIREWALL RULE
# --------------------------------------------------

def _rule_exists(name):
    safe = name.replace("'", "''")

    return (
        _ps(
            f"$r = Get-NetFirewallRule "
            f"-Name '{safe}' "
            f"-ErrorAction SilentlyContinue; "
            f"if ($r) {{ 'YES' }} "
            f"else {{ 'NO' }}"
        )
        == "YES"
    )


# --------------------------------------------------
# GET FIREWALL STATUS
# --------------------------------------------------

@router.get("/status")
def status():
    _init_db()

    with sqlite3.connect(DB_PATH) as con:
        rows = con.execute(
            """
            SELECT ip, rule_name
            FROM blocked_ips
            ORDER BY ip
            """
        ).fetchall()

    available = _admin()
    blocked = []

    for ip, rule in rows:
        if available:
            try:
                if not _rule_exists(rule):
                    continue

            except Exception:
                available = False

        blocked.append({
            "ip": ip,
            "rule_name": rule
        })

    return {
        "available": available,
        "blocked_ips": blocked
    }


# --------------------------------------------------
# GET RESPONSE HISTORY
# --------------------------------------------------

@router.get("/history")
def history():
    _init_db()

    with sqlite3.connect(DB_PATH) as con:
        con.row_factory = sqlite3.Row

        rows = con.execute(
            """
            SELECT *
            FROM firewall_actions
            ORDER BY id DESC
            LIMIT 200
            """
        ).fetchall()

    return {
        "actions": [
            dict(row)
            for row in rows
        ]
    }


# --------------------------------------------------
# BLOCK SOURCE IP
# --------------------------------------------------

@router.post("/block")
def block(payload: FirewallAction):
    _init_db()

    ip = _validate_ip(payload.ip)

    if not _admin():
        raise HTTPException(
            403,
            "Run the SOC backend as Windows Administrator "
            "to manage firewall rules."
        )

    try:
        if ip in _local_ips():
            raise HTTPException(
                400,
                "Blocking a local machine or gateway IP "
                "is prohibited."
            )

        with sqlite3.connect(DB_PATH) as con:
            row = con.execute(
                """
                SELECT rule_name
                FROM blocked_ips
                WHERE ip=?
                """,
                (ip,)
            ).fetchone()

        if row:
            if _rule_exists(row[0]):
                return {
                    "success": True,
                    "message": f"{ip} is already blocked."
                }

            rule = row[0]

        else:
            rule = (
                RULE_PREFIX
                + uuid.uuid4().hex
            )

        _ps(
            f"New-NetFirewallRule "
            f"-Name '{rule}' "
            f"-DisplayName 'Autonomous SOC Block {ip}' "
            f"-Direction Inbound "
            f"-Action Block "
            f"-RemoteAddress '{ip}' "
            f"-Profile Any "
            f"-Enabled True "
            f"-ErrorAction Stop "
            f"| Out-Null"
        )

        with sqlite3.connect(DB_PATH) as con:
            con.execute(
                """
                INSERT OR REPLACE INTO blocked_ips
                (ip, rule_name, created_at)
                VALUES (?, ?, ?)
                """,
                (
                    ip,
                    rule,
                    datetime.now(
                        timezone.utc
                    ).isoformat()
                )
            )

        _log(
            "BLOCK",
            ip,
            payload.alert_id,
            "SUCCESS",
            "Inbound firewall rule created."
        )

        return {
            "success": True,
            "message": (
                f"Inbound traffic from {ip} is blocked."
            )
        }

    except HTTPException:
        raise

    except Exception as exc:
        _log(
            "BLOCK",
            ip,
            payload.alert_id,
            "FAILED",
            str(exc)
        )

        raise HTTPException(
            500,
            f"Could not block IP: {exc}"
        )


# --------------------------------------------------
# UNBLOCK SOURCE IP
# --------------------------------------------------

@router.post("/unblock")
def unblock(payload: FirewallAction):
    _init_db()

    ip = _validate_ip(payload.ip)

    if not _admin():
        raise HTTPException(
            403,
            "Run the SOC backend as Windows Administrator "
            "to manage firewall rules."
        )

    with sqlite3.connect(DB_PATH) as con:
        row = con.execute(
            """
            SELECT rule_name
            FROM blocked_ips
            WHERE ip=?
            """,
            (ip,)
        ).fetchone()

    if not row:
        raise HTTPException(
            404,
            "This IP has no app-managed firewall rule."
        )

    rule = row[0]

    if not rule.startswith(RULE_PREFIX):
        raise HTTPException(
            403,
            "Refusing to remove a rule not owned "
            "by this application."
        )

    try:
        if _rule_exists(rule):
            _ps(
                f"Remove-NetFirewallRule "
                f"-Name '{rule}' "
                f"-ErrorAction Stop"
            )

        with sqlite3.connect(DB_PATH) as con:
            con.execute(
                """
                DELETE FROM blocked_ips
                WHERE ip=?
                """,
                (ip,)
            )

        _log(
            "UNBLOCK",
            ip,
            payload.alert_id,
            "SUCCESS",
            "App-owned firewall rule removed."
        )

        return {
            "success": True,
            "message": (
                f"App-managed block removed for {ip}."
            )
        }

    except Exception as exc:
        _log(
            "UNBLOCK",
            ip,
            payload.alert_id,
            "FAILED",
            str(exc)
        )

        raise HTTPException(
            500,
            f"Could not unblock IP: {exc}"
        )
