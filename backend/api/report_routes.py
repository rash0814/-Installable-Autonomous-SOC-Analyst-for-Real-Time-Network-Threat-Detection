
"""
AUTONOMOUS SOC ANALYST
Professional Hybrid Cybersecurity PDF Report

File: backend/api/report_routes.py

Requirements:
    pip install reportlab tzdata

Existing endpoint:
    GET /api/reports/pdf

No changes required to React Reports page,
detection engine, or firewall endpoints.
"""

import json
import sqlite3
from collections import Counter
from datetime import date, datetime
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle,
)
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    PageTemplate,
    Frame,
    NextPageTemplate,
    PageBreak,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    Flowable,
    CondPageBreak,
)

from backend.database.alert_database import DATABASE_PATH
from backend.api.firewall_routes import (
    DB_PATH as FIREWALL_DB_PATH,
)


# ==================================================
# CONFIGURATION
# ==================================================

router = APIRouter(
    prefix="/api/reports",
    tags=["Reports"],
)

TZ = ZoneInfo("Asia/Colombo")

PAGE_WIDTH, PAGE_HEIGHT = A4

MARGIN = 17 * mm
CONTENT_WIDTH = PAGE_WIDTH - (2 * MARGIN)

NAVY = colors.HexColor("#081A2F")
NAVY_2 = colors.HexColor("#102A45")
NAVY_3 = colors.HexColor("#173C5C")

CYAN = colors.HexColor("#00C8F8")
BLUE = colors.HexColor("#1674B8")

WHITE = colors.white
OFF_WHITE = colors.HexColor("#F5F8FC")
LIGHT_BLUE = colors.HexColor("#EAF5FB")

TEXT = colors.HexColor("#243448")
MUTED = colors.HexColor("#65758A")
BORDER = colors.HexColor("#DCE6EF")

HIGH_COLOR = colors.HexColor("#E05260")
MEDIUM_COLOR = colors.HexColor("#F0A83C")
LOW_COLOR = colors.HexColor("#21A886")
UNKNOWN_COLOR = colors.HexColor("#8795A5")

THREAT_NAMES = {
    "POSSIBLE_PORT_SCAN":
        "Possible Port Scan",

    "POSSIBLE_SSH_BRUTE_FORCE":
        "Possible SSH Brute Force",

    "POSSIBLE_DNS_FLOOD":
        "Possible DNS Flood",

    "POSSIBLE_ARP_SPOOFING":
        "Possible ARP Spoofing",

    "POSSIBLE_HIGH_VOLUME_ATTACK":
        "Possible High-Volume Traffic Attack",

    "POSSIBLE_DISTRIBUTED_TRAFFIC_SPIKE":
        "Possible Distributed Traffic Spike",
}


# ==================================================
# COMMON HELPERS
# ==================================================

def safe(value):
    if value is None or value == "":
        return "Not recorded"

    if isinstance(value, (dict, list)):
        value = json.dumps(
            value,
            ensure_ascii=True,
        )

    return escape(str(value))


def parse_timestamp(value):
    if not value:
        return None

    try:
        dt = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        # Existing naive detector timestamps
        # are treated as Sri Lankan local time.
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=TZ)

        return dt.astimezone(TZ)

    except (
        TypeError,
        ValueError,
        OverflowError,
    ):
        return None


def display_time(value):
    dt = parse_timestamp(value)

    if dt is None:
        return "Not recorded"

    return dt.strftime(
        "%d %b %Y %H:%M:%S"
    )


def threat_label(value):
    return THREAT_NAMES.get(
        value,
        str(value).replace("_", " ").title(),
    )


def severity_color(level):
    return {
        "HIGH": HIGH_COLOR,
        "MEDIUM": MEDIUM_COLOR,
        "LOW": LOW_COLOR,
    }.get(level, UNKNOWN_COLOR)


# ==================================================
# READ REAL ALERT DATABASE
# ==================================================

def read_alerts(
    start_date,
    end_date,
    severity,
    include_tests,
):
    path = Path(DATABASE_PATH)

    if not path.is_file():
        raise HTTPException(
            status_code=503,
            detail="Alert database unavailable.",
        )

    try:
        with sqlite3.connect(
            str(path),
            timeout=20,
        ) as con:

            con.row_factory = sqlite3.Row

            rows = con.execute(
                """
                SELECT
                    id,
                    timestamp,
                    threat_type,
                    severity,
                    classification,
                    alert_data
                FROM alerts
                ORDER BY id DESC
                """
            ).fetchall()

    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Unable to read alert database.",
        ) from exc

    alerts = []
    invalid_count = 0

    for row in rows:
        try:
            alert = json.loads(
                row["alert_data"]
            )

            if not isinstance(alert, dict):
                continue

        except (ValueError, TypeError):
            continue

        threat = str(
            alert.get("threat_type")
            or row["threat_type"]
            or "UNKNOWN"
        ).upper()

        level = str(
            alert.get("severity")
            or row["severity"]
            or "UNKNOWN"
        ).upper()

        classification = str(
            alert.get("classification")
            or row["classification"]
            or ""
        ).upper()

        if not include_tests:
            if (
                classification == "TEST"
                or threat == "DATABASE_TEST"
            ):
                continue

        if severity != "ALL":
            if level != severity:
                continue

        timestamp = (
            alert.get("timestamp")
            or row["timestamp"]
        )

        dt = parse_timestamp(timestamp)

        if dt is None:
            invalid_count += 1
            continue

        if not (
            start_date <= dt.date() <= end_date
        ):
            continue

        alert["id"] = row["id"]
        alert["_timestamp"] = dt
        alert["_severity"] = level
        alert["_threat"] = threat

        alerts.append(alert)

    alerts.sort(
        key=lambda item: (
            item["_timestamp"],
            item["id"],
        ),
        reverse=True,
    )

    return alerts, invalid_count


# ==================================================
# READ REAL FIREWALL AUDIT DATABASE
# ==================================================

def read_firewall_actions(
    start_date,
    end_date,
):
    path = Path(FIREWALL_DB_PATH)

    if not path.is_file():
        return (
            [],
            "Firewall audit database unavailable.",
        )

    try:
        with sqlite3.connect(
            str(path),
            timeout=20,
        ) as con:

            con.row_factory = sqlite3.Row

            exists = con.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                AND name = 'firewall_actions'
                """
            ).fetchone()

            if not exists:
                return (
                    [],
                    "Firewall audit table unavailable.",
                )

            rows = con.execute(
                """
                SELECT
                    id,
                    timestamp,
                    action,
                    ip,
                    alert_id,
                    status,
                    message
                FROM firewall_actions
                ORDER BY id DESC
                """
            ).fetchall()

    except sqlite3.Error:
        return (
            [],
            "Firewall audit database could not be read.",
        )

    actions = []
    invalid_count = 0

    for row in rows:
        dt = parse_timestamp(
            row["timestamp"]
        )

        if dt is None:
            invalid_count += 1
            continue

        if not (
            start_date <= dt.date() <= end_date
        ):
            continue

        item = dict(row)
        item["_timestamp"] = dt

        actions.append(item)

    actions.sort(
        key=lambda item: (
            item["_timestamp"],
            item["id"],
        ),
        reverse=True,
    )

    note = None

    if invalid_count:
        note = (
            f"{invalid_count} firewall records "
            "had unreadable timestamps."
        )

    return actions, note


# ==================================================
# PDF TYPOGRAPHY
# ==================================================

def make_styles():
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="SOC_Title",
        fontName="Helvetica-Bold",
        fontSize=19,
        leading=24,
        textColor=NAVY,
        spaceAfter=10,
    ))

    styles.add(ParagraphStyle(
        name="SOC_Section",
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=NAVY,
        spaceBefore=16,
        spaceAfter=9,
        keepWithNext=True,
    ))

    styles.add(ParagraphStyle(
        name="SOC_Subheading",
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=13,
        textColor=BLUE,
        spaceBefore=11,
        spaceAfter=6,
        keepWithNext=True,
    ))

    styles.add(ParagraphStyle(
        name="SOC_Body",
        fontName="Helvetica",
        fontSize=8.6,
        leading=13,
        textColor=TEXT,
        spaceAfter=8,
    ))

    styles.add(ParagraphStyle(
        name="SOC_Small",
        fontName="Helvetica",
        fontSize=7.3,
        leading=11,
        textColor=MUTED,
        spaceAfter=5,
    ))

    styles.add(ParagraphStyle(
        name="SOC_Cell",
        fontName="Helvetica",
        fontSize=7.2,
        leading=10,
        textColor=TEXT,
    ))

    styles.add(ParagraphStyle(
        name="SOC_TableHeader",
        fontName="Helvetica-Bold",
        fontSize=7.2,
        leading=10,
        textColor=WHITE,
    ))

    styles.add(ParagraphStyle(
        name="SOC_KPI_Label",
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=MUTED,
        alignment=TA_CENTER,
    ))

    styles.add(ParagraphStyle(
        name="SOC_KPI_Value",
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=25,
        textColor=NAVY,
        alignment=TA_CENTER,
    ))

    return styles


def p(value, style):
    return Paragraph(
        safe(value),
        style,
    )


# ==================================================
# PROFESSIONAL TABLES
# ==================================================

def make_table(
    headers,
    rows,
    widths,
    styles,
):
    data = [
        [
            p(value, styles["SOC_TableHeader"])
            for value in headers
        ]
    ]

    for row in rows:
        data.append([
            p(value, styles["SOC_Cell"])
            for value in row
        ])

    table = Table(
        data,
        colWidths=widths,
        repeatRows=1,
        hAlign="LEFT",
        splitByRow=1,
    )

    table.setStyle(TableStyle([
        (
            "BACKGROUND",
            (0, 0),
            (-1, 0),
            NAVY_2,
        ),
        (
            "ROWBACKGROUNDS",
            (0, 1),
            (-1, -1),
            [WHITE, OFF_WHITE],
        ),
        (
            "LINEBELOW",
            (0, 0),
            (-1, 0),
            1,
            CYAN,
        ),
        (
            "VALIGN",
            (0, 0),
            (-1, -1),
            "TOP",
        ),
        (
            "LEFTPADDING",
            (0, 0),
            (-1, -1),
            8,
        ),
        (
            "RIGHTPADDING",
            (0, 0),
            (-1, -1),
            8,
        ),
        (
            "TOPPADDING",
            (0, 0),
            (-1, -1),
            7,
        ),
        (
            "BOTTOMPADDING",
            (0, 0),
            (-1, -1),
            7,
        ),
    ]))

    return table


# ==================================================
# KPI CARDS
# ==================================================

def make_kpi_cards(
    values,
    styles,
):
    cells = []

    for label, value in values:
        cell = [
            p(
                str(value),
                styles["SOC_KPI_Value"],
            ),
            Spacer(1, 4),
            p(
                label,
                styles["SOC_KPI_Label"],
            ),
        ]

        cells.append(cell)

    count = len(cells)

    card_table = Table(
        [cells],
        colWidths=[
            CONTENT_WIDTH / count
        ] * count,
        hAlign="LEFT",
    )

    card_table.setStyle(TableStyle([
        (
            "BACKGROUND",
            (0, 0),
            (-1, -1),
            LIGHT_BLUE,
        ),
        (
            "BOX",
            (0, 0),
            (-1, -1),
            0.6,
            BORDER,
        ),
        (
            "INNERGRID",
            (0, 0),
            (-1, -1),
            0.6,
            BORDER,
        ),
        (
            "VALIGN",
            (0, 0),
            (-1, -1),
            "MIDDLE",
        ),
        (
            "TOPPADDING",
            (0, 0),
            (-1, -1),
            13,
        ),
        (
            "BOTTOMPADDING",
            (0, 0),
            (-1, -1),
            12,
        ),
    ]))

    return card_table


# ==================================================
# VECTOR BAR CHART
# ==================================================

class SOCBarChart(Flowable):

    def __init__(
        self,
        items,
        width=CONTENT_WIDTH,
        color=BLUE,
        severity_mode=False,
    ):
        super().__init__()

        self.items = items
        self.width = width
        self.color = color
        self.severity_mode = severity_mode

        self.height = max(
            40,
            len(items) * 29 + 15,
        )

    def draw(self):
        c = self.canv

        if not self.items:
            c.setFillColor(MUTED)
            c.setFont("Helvetica", 8)
            c.drawString(
                0,
                self.height - 15,
                "No matching records.",
            )
            return

        maximum = max(
            value for _, value in self.items
        ) or 1

        label_width = self.width * 0.43

        available = (
            self.width
            - label_width
            - 37
        )

        for index, (label, value) in enumerate(
            self.items
        ):
            y = (
                self.height
                - 23
                - index * 29
            )

            text = str(label)

            c.setFont("Helvetica", 7.5)
            c.setFillColor(TEXT)

            while (
                len(text) > 4
                and c.stringWidth(
                    text,
                    "Helvetica",
                    7.5,
                ) > label_width - 12
            ):
                text = text[:-2]

            if text != str(label):
                text = text[:-3] + "..."

            c.drawString(
                0,
                y + 2,
                text,
            )

            c.setFillColor(LIGHT_BLUE)

            c.roundRect(
                label_width,
                y,
                available,
                12,
                4,
                fill=1,
                stroke=0,
            )

            if self.severity_mode:
                bar_color = severity_color(
                    str(label).upper()
                )
            else:
                bar_color = self.color

            if value > 0:
                c.setFillColor(bar_color)

                c.roundRect(
                    label_width,
                    y,
                    max(
                        2,
                        available * value / maximum,
                    ),
                    12,
                    4,
                    fill=1,
                    stroke=0,
                )

            c.setFont(
                "Helvetica-Bold",
                8,
            )
            c.setFillColor(NAVY)

            c.drawRightString(
                self.width,
                y + 2,
                str(value),
            )


# ==================================================
# PDF PAGE DESIGN
# ==================================================

def draw_cover(canvas, doc):
    canvas.saveState()

    # Full dark navy background
    canvas.setFillColor(NAVY)

    canvas.rect(
        0,
        0,
        PAGE_WIDTH,
        PAGE_HEIGHT,
        fill=1,
        stroke=0,
    )

    # Top cyan accent
    canvas.setFillColor(CYAN)

    canvas.rect(
        0,
        PAGE_HEIGHT - 9 * mm,
        PAGE_WIDTH,
        3 * mm,
        fill=1,
        stroke=0,
    )

    # Decorative cybersecurity rings
    cx = PAGE_WIDTH - 37 * mm
    cy = PAGE_HEIGHT - 53 * mm

    canvas.setStrokeColor(
        colors.HexColor("#145B83")
    )
    canvas.setLineWidth(1.5)

    for radius in [
        19 * mm,
        25 * mm,
        31 * mm,
    ]:
        canvas.circle(
            cx,
            cy,
            radius,
            fill=0,
            stroke=1,
        )

    canvas.setStrokeColor(CYAN)
    canvas.setLineWidth(2)

    canvas.circle(
        cx,
        cy,
        22 * mm,
        fill=0,
        stroke=1,
    )

    # Simple shield icon
    shield = canvas.beginPath()

    shield.moveTo(
        cx,
        cy + 13 * mm,
    )

    shield.lineTo(
        cx + 12 * mm,
        cy + 7 * mm,
    )

    shield.lineTo(
        cx + 10 * mm,
        cy - 7 * mm,
    )

    shield.lineTo(
        cx,
        cy - 14 * mm,
    )

    shield.lineTo(
        cx - 10 * mm,
        cy - 7 * mm,
    )

    shield.lineTo(
        cx - 12 * mm,
        cy + 7 * mm,
    )

    shield.close()

    canvas.drawPath(
        shield,
        fill=0,
        stroke=1,
    )

    canvas.setFont(
        "Helvetica-Bold",
        11,
    )

    canvas.setFillColor(CYAN)

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 34 * mm,
        "AUTONOMOUS SOC ANALYST",
    )

    canvas.setFont(
        "Helvetica-Bold",
        25,
    )

    canvas.setFillColor(WHITE)

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 112 * mm,
        "SECURITY",
    )

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 126 * mm,
        "MONITORING",
    )

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 140 * mm,
        "REPORT",
    )

    canvas.setStrokeColor(CYAN)
    canvas.setLineWidth(2)

    canvas.line(
        MARGIN,
        PAGE_HEIGHT - 151 * mm,
        PAGE_WIDTH - MARGIN,
        PAGE_HEIGHT - 151 * mm,
    )

    canvas.setFont(
        "Helvetica",
        10,
    )

    canvas.setFillColor(
        colors.HexColor("#B8D5E8")
    )

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 162 * mm,
        "Network Threat Detection",
    )

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 170 * mm,
        "Security Alerts and Firewall Audit",
    )

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 178 * mm,
        "Evidence-Based SOC Reporting",
    )

    # Footer
    canvas.setFont(
        "Helvetica-Bold",
        8,
    )

    canvas.setFillColor(CYAN)

    canvas.drawString(
        MARGIN,
        29 * mm,
        "INTERNAL SECURITY DOCUMENT",
    )

    canvas.setFont(
        "Helvetica",
        8,
    )

    canvas.setFillColor(
        colors.HexColor("#9EB6CB")
    )

    canvas.drawString(
        MARGIN,
        22 * mm,
        "Generated by Autonomous SOC Analyst",
    )

    canvas.restoreState()


def draw_content_page(canvas, doc):
    canvas.saveState()

    # White page
    canvas.setFillColor(WHITE)

    canvas.rect(
        0,
        0,
        PAGE_WIDTH,
        PAGE_HEIGHT,
        fill=1,
        stroke=0,
    )

    # Dark navy header
    canvas.setFillColor(NAVY)

    canvas.rect(
        0,
        PAGE_HEIGHT - 17 * mm,
        PAGE_WIDTH,
        17 * mm,
        fill=1,
        stroke=0,
    )

    canvas.setFillColor(CYAN)

    canvas.rect(
        0,
        PAGE_HEIGHT - 18 * mm,
        PAGE_WIDTH,
        1 * mm,
        fill=1,
        stroke=0,
    )

    canvas.setFont(
        "Helvetica-Bold",
        8,
    )

    canvas.setFillColor(WHITE)

    canvas.drawString(
        MARGIN,
        PAGE_HEIGHT - 11 * mm,
        "AUTONOMOUS SOC ANALYST",
    )

    canvas.setFont(
        "Helvetica",
        7,
    )

    canvas.setFillColor(
        colors.HexColor("#A7DDED")
    )

    canvas.drawRightString(
        PAGE_WIDTH - MARGIN,
        PAGE_HEIGHT - 11 * mm,
        "SECURITY MONITORING REPORT",
    )

    # Footer line
    canvas.setStrokeColor(BORDER)

    canvas.line(
        MARGIN,
        16 * mm,
        PAGE_WIDTH - MARGIN,
        16 * mm,
    )

    canvas.setFont(
        "Helvetica",
        7,
    )

    canvas.setFillColor(MUTED)

    canvas.drawString(
        MARGIN,
        11 * mm,
        "INTERNAL | Detection evidence and audit records",
    )

    canvas.drawRightString(
        PAGE_WIDTH - MARGIN,
        11 * mm,
        f"Page {doc.page}",
    )

    canvas.restoreState()


# ==================================================
# DOCUMENT TEMPLATE
# ==================================================

class SOCReportDocument(BaseDocTemplate):

    def __init__(self, buffer):
        super().__init__(
            buffer,
            pagesize=A4,
            leftMargin=MARGIN,
            rightMargin=MARGIN,
            topMargin=26 * mm,
            bottomMargin=23 * mm,
            title="SOC Security Monitoring Report",
            author="Autonomous SOC Analyst",
        )

        cover_frame = Frame(
            MARGIN,
            23 * mm,
            CONTENT_WIDTH,
            PAGE_HEIGHT - 46 * mm,
            leftPadding=0,
            rightPadding=0,
            topPadding=0,
            bottomPadding=0,
            id="cover_frame",
        )

        content_frame = Frame(
            MARGIN,
            23 * mm,
            CONTENT_WIDTH,
            PAGE_HEIGHT - 49 * mm,
            leftPadding=0,
            rightPadding=0,
            topPadding=0,
            bottomPadding=0,
            id="content_frame",
        )

        self.addPageTemplates([
            PageTemplate(
                id="Cover",
                frames=[cover_frame],
                onPage=draw_cover,
            ),
            PageTemplate(
                id="Content",
                frames=[content_frame],
                onPage=draw_content_page,
            ),
        ])


# ==================================================
# DETECTION EVIDENCE
# ==================================================

def get_evidence(alert):
    threat = alert["_threat"]

    field_map = {
        "POSSIBLE_PORT_SCAN": [
            "unique_ports",
            "attempt_count",
            "sample_ports",
            "time_window_seconds",
        ],

        "POSSIBLE_SSH_BRUTE_FORCE": [
            "failed_attempts",
            "threshold",
            "time_window_minutes",
        ],

        "POSSIBLE_DNS_FLOOD": [
            "query_count",
            "unique_domains",
            "max_repeated_queries",
            "time_window_seconds",
        ],

        "POSSIBLE_ARP_SPOOFING": [
            "previous_mac",
            "observed_mac",
            "conflict_count",
            "conflict_threshold",
        ],

        "POSSIBLE_HIGH_VOLUME_ATTACK": [
            "packets_per_second",
            "baseline_packets_per_second",
            "spike_multiplier",
            "tcp_syn_packets",
            "tcp_syn_ratio",
        ],

        "POSSIBLE_DISTRIBUTED_TRAFFIC_SPIKE": [
            "packets_per_second",
            "baseline_packets_per_second",
            "spike_multiplier",
            "unique_source_ips",
            "tcp_syn_packets",
            "tcp_syn_ratio",
            "top_sources",
        ],
    }

    fields = field_map.get(
        threat,
        [],
    )

    result = []

    for field in fields:
        if alert.get(field) is not None:
            result.append((
                field.replace("_", " ").title(),
                alert[field],
            ))

    return result


# ==================================================
# REPORT GENERATION
# ==================================================

def generate_report(
    alerts,
    actions,
    start_date,
    end_date,
    severity,
    include_tests,
    invalid_alerts,
    firewall_note,
):
    buffer = BytesIO()

    doc = SOCReportDocument(buffer)

    styles = make_styles()

    story = []

    generated = datetime.now(TZ)

    report_id = (
        f"SOC-RPT-{generated:%Y%m%d-%H%M%S}"
    )

    severity_counts = Counter(
        a["_severity"]
        for a in alerts
    )

    threat_counts = Counter(
        a["_threat"]
        for a in alerts
    )

    action_counts = Counter(
        (
            str(a["action"]).upper(),
            str(a["status"]).upper(),
        )
        for a in actions
    )

    # ==============================================
    # COVER PAGE
    # ==============================================

    # The cover background and title are drawn
    # directly by draw_cover().
    # Keep a small invisible flowable so the
    # first page is actually created.
    story.append(Spacer(1, 10))

    story.append(
        NextPageTemplate("Content")
    )

    story.append(PageBreak())

    # ==============================================
    # 1. EXECUTIVE SUMMARY
    # ==============================================

    story.append(p(
        "1. Executive Summary",
        styles["SOC_Title"],
    ))

    story.append(p(
        "This report summarizes stored network "
        "security detections and manually initiated "
        "firewall response actions recorded by "
        "Autonomous SOC Analyst.",
        styles["SOC_Body"],
    ))

    story.append(make_table(
        ["Report Information", "Details"],
        [
            ("Report Reference", report_id),
            (
                "Reporting Period",
                f"{start_date} to {end_date}",
            ),
            (
                "Generated",
                generated.strftime(
                    "%d %b %Y %H:%M:%S"
                ),
            ),
            (
                "Time Zone",
                "Asia/Colombo (UTC+05:30)",
            ),
            (
                "Severity Filter",
                severity,
            ),
            (
                "Test Records",
                (
                    "Included"
                    if include_tests
                    else "Excluded"
                ),
            ),
            (
                "Classification",
                "Internal",
            ),
        ],
        [
            CONTENT_WIDTH * 0.32,
            CONTENT_WIDTH * 0.68,
        ],
        styles,
    ))

    story.append(Spacer(1, 15))

    story.append(make_kpi_cards(
        [
            ("TOTAL ALERTS", len(alerts)),
            (
                "HIGH SEVERITY",
                severity_counts["HIGH"],
            ),
            (
                "MEDIUM SEVERITY",
                severity_counts["MEDIUM"],
            ),
            (
                "FIREWALL ACTIONS",
                len(actions),
            ),
        ],
        styles,
    ))

    story.append(Spacer(1, 15))

    story.append(p(
        f"The selected reporting period contains "
        f"{len(alerts)} stored detection records "
        f"and {len(actions)} firewall audit actions. "
        "These records are not equivalent to "
        "confirmed compromises or independently "
        "verified security incidents.",
        styles["SOC_Body"],
    ))

    # ==============================================
    # 2. SEVERITY ANALYSIS
    # ==============================================

    story.append(CondPageBreak(150))

    story.append(p(
        "2. Severity Analysis",
        styles["SOC_Section"],
    ))

    severity_levels = [
        "HIGH",
        "MEDIUM",
        "LOW",
        "UNKNOWN",
    ]

    severity_rows = []

    severity_chart = []

    for level in severity_levels:
        count = severity_counts[level]

        if level == "UNKNOWN" and count == 0:
            continue

        percentage = (
            100 * count / len(alerts)
            if alerts
            else 0
        )

        severity_rows.append((
            level,
            count,
            f"{percentage:.1f}%",
        ))

        severity_chart.append((
            level,
            count,
        ))

    story.append(make_table(
        [
            "Severity",
            "Alert Records",
            "Percentage",
        ],
        severity_rows,
        [
            CONTENT_WIDTH * 0.4,
            CONTENT_WIDTH * 0.3,
            CONTENT_WIDTH * 0.3,
        ],
        styles,
    ))

    story.append(Spacer(1, 14))

    story.append(SOCBarChart(
        severity_chart,
        severity_mode=True,
    ))

    # ==============================================
    # 3. THREAT DISTRIBUTION
    # ==============================================

    story.append(CondPageBreak(170))

    story.append(p(
        "3. Threat Detection Distribution",
        styles["SOC_Section"],
    ))

    threat_rows = [
        (
            threat_label(name),
            count,
        )
        for name, count
        in threat_counts.most_common()
    ]

    story.append(make_table(
        [
            "Detection Category",
            "Alert Records",
        ],
        threat_rows or [
            ("No matching alerts", 0)
        ],
        [
            CONTENT_WIDTH * 0.76,
            CONTENT_WIDTH * 0.24,
        ],
        styles,
    ))

    story.append(Spacer(1, 14))

    story.append(SOCBarChart(
        [
            (
                threat_label(name),
                count,
            )
            for name, count
            in threat_counts.most_common()
        ],
        color=CYAN,
    ))

    # ==============================================
    # 4. ALERT REGISTER
    # ==============================================

    story.append(CondPageBreak(110))

    story.append(p(
        "4. Security Alert Register",
        styles["SOC_Section"],
    ))

    alert_rows = []

    for alert in alerts:
        alert_rows.append((
            alert["id"],
            display_time(
                alert.get("timestamp")
            ),
            threat_label(
                alert["_threat"]
            ),
            alert["_severity"],
            alert.get("source_ip") or "-",
        ))

    story.append(make_table(
        [
            "ID",
            "Detection Time",
            "Threat",
            "Severity",
            "Source IP",
        ],
        alert_rows or [
            (
                "-",
                "-",
                "No matching alerts",
                "-",
                "-",
            )
        ],
        [
            CONTENT_WIDTH * 0.07,
            CONTENT_WIDTH * 0.25,
            CONTENT_WIDTH * 0.34,
            CONTENT_WIDTH * 0.13,
            CONTENT_WIDTH * 0.21,
        ],
        styles,
    ))

    # ==============================================
    # 5. DETAILED DETECTION EVIDENCE
    # ==============================================

    story.append(CondPageBreak(145))

    story.append(p(
        "5. Detailed Detection Evidence",
        styles["SOC_Section"],
    ))

    if not alerts:
        story.append(p(
            "No matching detection records.",
            styles["SOC_Body"],
        ))

    for alert in alerts:
        story.append(
            CondPageBreak(145)
        )

        heading = (
            f"Alert #{alert['id']} | "
            f"{threat_label(alert['_threat'])} | "
            f"{alert['_severity']}"
        )

        story.append(p(
            heading,
            styles["SOC_Subheading"],
        ))

        details = [
            (
                "Detection Time",
                display_time(
                    alert.get("timestamp")
                ),
            ),
            (
                "Last Updated",
                (
                    display_time(
                        alert.get("last_updated")
                    )
                    if alert.get("last_updated")
                    else "Not recorded"
                ),
            ),
            (
                "Source IP",
                alert.get("source_ip"),
            ),
            (
                "Destination IP",
                alert.get("destination_ip"),
            ),
            (
                "Network Interface",
                alert.get("interface"),
            ),
            (
                "Detection Method",
                alert.get("detection_method"),
            ),
            (
                "Classification",
                alert.get("classification"),
            ),
        ]

        details.extend(
            get_evidence(alert)
        )

        details.append((
            "Detector Description",
            alert.get("description"),
        ))

        story.append(make_table(
            [
                "Evidence Field",
                "Recorded Value",
            ],
            details,
            [
                CONTENT_WIDTH * 0.30,
                CONTENT_WIDTH * 0.70,
            ],
            styles,
        ))

        story.append(Spacer(1, 8))

    # ==============================================
    # 6. FIREWALL AUDIT
    # ==============================================

    story.append(CondPageBreak(145))

    story.append(p(
        "6. Firewall Response & Audit History",
        styles["SOC_Section"],
    ))

    story.append(p(
        "This section contains actual firewall "
        "actions recorded by the application. "
        "A SUCCESS status indicates the action "
        "was recorded as completed at that time. "
        "It does not prove that the firewall rule "
        "remains active or that traffic stopped.",
        styles["SOC_Body"],
    ))

    story.append(make_kpi_cards(
        [
            (
                "BLOCK SUCCESS",
                action_counts[
                    ("BLOCK", "SUCCESS")
                ],
            ),
            (
                "UNBLOCK SUCCESS",
                action_counts[
                    ("UNBLOCK", "SUCCESS")
                ],
            ),
            (
                "FAILED ACTIONS",
                sum(
                    count
                    for (action, status), count
                    in action_counts.items()
                    if status == "FAILED"
                ),
            ),
        ],
        styles,
    ))

    story.append(Spacer(1, 14))

    action_rows = []

    for action in actions:
        action_rows.append((
            action["id"],
            display_time(
                action["timestamp"]
            ),
            action["action"],
            action["ip"],
            action["status"],
            (
                action["alert_id"]
                if action["alert_id"] is not None
                else "-"
            ),
        ))

    story.append(make_table(
        [
            "ID",
            "Action Time",
            "Action",
            "IP Address",
            "Status",
            "Alert ID",
        ],
        action_rows or [
            (
                "-",
                "-",
                "No actions",
                "-",
                "-",
                "-",
            )
        ],
        [
            CONTENT_WIDTH * 0.06,
            CONTENT_WIDTH * 0.25,
            CONTENT_WIDTH * 0.14,
            CONTENT_WIDTH * 0.24,
            CONTENT_WIDTH * 0.17,
            CONTENT_WIDTH * 0.14,
        ],
        styles,
    ))

    if actions:
        story.append(p(
            "Recorded Firewall Action Messages",
            styles["SOC_Subheading"],
        ))

        story.append(make_table(
            [
                "Audit ID",
                "Response Message",
            ],
            [
                (
                    action["id"],
                    action["message"],
                )
                for action in actions
            ],
            [
                CONTENT_WIDTH * 0.16,
                CONTENT_WIDTH * 0.84,
            ],
            styles,
        ))

    if firewall_note:
        story.append(p(
            firewall_note,
            styles["SOC_Small"],
        ))

    # ==============================================
    # 7. FINDINGS
    # ==============================================

    story.append(CondPageBreak(125))

    story.append(p(
        "7. Findings and Security Assessment",
        styles["SOC_Section"],
    ))

    if alerts:
        name, count = (
            threat_counts.most_common(1)[0]
        )

        story.append(p(
            f"The most frequently recorded "
            f"detection category was "
            f"{threat_label(name)} "
            f"with {count} alert records. "
            "This observation identifies a "
            "category requiring review, "
            "not a confirmed attack.",
            styles["SOC_Body"],
        ))

        if severity_counts["HIGH"] > 0:
            story.append(p(
                f"{severity_counts['HIGH']} "
                "high-severity alert records "
                "were present. Review their "
                "underlying evidence and "
                "authorized testing context.",
                styles["SOC_Body"],
            ))

    else:
        story.append(p(
            "No matching alerts were found. "
            "This does not prove the absence "
            "of malicious activity.",
            styles["SOC_Body"],
        ))

    failed_actions = sum(
        count
        for (action, status), count
        in action_counts.items()
        if status == "FAILED"
    )

    if failed_actions:
        story.append(p(
            f"{failed_actions} firewall actions "
            "were recorded as failed. "
            "Review the corresponding "
            "audit messages.",
            styles["SOC_Body"],
        ))

    # ==============================================
    # 8. RECOMMENDATIONS
    # ==============================================

    story.append(p(
        "8. Recommended Analyst Actions",
        styles["SOC_Section"],
    ))

    recommendations = [
        "Validate high-severity detections "
        "using original network and "
        "authentication evidence.",

        "Check whether suspicious activity "
        "matches authorized testing "
        "or expected system behavior.",

        "Correlate related alerts by "
        "source, destination and "
        "observation time.",

        "Review manual firewall actions "
        "and independently verify "
        "current rule state.",

        "Document investigation outcomes "
        "and confirmed false positives.",
    ]

    for index, recommendation in enumerate(
        recommendations,
        1,
    ):
        story.append(p(
            f"{index}. {recommendation}",
            styles["SOC_Body"],
        ))

    # ==============================================
    # 9. LIMITATIONS
    # ==============================================

    story.append(p(
        "9. Report Limitations",
        styles["SOC_Section"],
    ))

    story.append(p(
        "This report is based on locally stored "
        "SQLite detection alerts and firewall "
        "audit records. It is not a complete "
        "packet capture, independent forensic "
        "investigation or proof of compromise. "
        "Source IP addresses may be spoofed "
        "or shared. Alert classifications "
        "are detector outputs rather than "
        "confirmed analyst findings.",
        styles["SOC_Body"],
    ))

    story.append(p(
        "Historical bandwidth measurements, "
        "live firewall rule status and "
        "machine-learning evaluation metrics "
        "are not reconstructed from these "
        "alert records. Repeated detections "
        "may relate to the same underlying "
        "network activity.",
        styles["SOC_Body"],
    ))

    story.append(p(
        "Naive timestamps are interpreted "
        "as Asia/Colombo local time. "
        "Offset-aware timestamps are "
        "converted to Asia/Colombo. "
        "Incident-key updates may change "
        "stored evidence while retaining "
        "the original detection timestamp.",
        styles["SOC_Body"],
    ))

    if invalid_alerts:
        story.append(p(
            f"Data quality note: "
            f"{invalid_alerts} eligible alert "
            "records were excluded due "
            "to unreadable timestamps.",
            styles["SOC_Small"],
        ))

    story.append(Spacer(1, 14))

    story.append(p(
        f"END OF REPORT | {report_id}",
        styles["SOC_Small"],
    ))

    # ==============================================
    # BUILD
    # ==============================================

    try:
        doc.build(story)

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to generate PDF report: "
                f"{type(exc).__name__}"
            ),
        ) from exc

    buffer.seek(0)

    return buffer, report_id


# ==================================================
# EXISTING REPORT DOWNLOAD ENDPOINT
# ==================================================

@router.get("/pdf")
def download_security_report(
    start_date: date = Query(...),
    end_date: date = Query(...),
    severity: str = Query(
        "ALL",
        pattern="^(ALL|HIGH|MEDIUM|LOW)$",
    ),
    include_tests: bool = Query(False),
):
    if start_date > end_date:
        raise HTTPException(
            status_code=400,
            detail=(
                "Start date cannot be "
                "after end date."
            ),
        )

    alerts, invalid_alerts = read_alerts(
        start_date,
        end_date,
        severity,
        include_tests,
    )

    actions, firewall_note = (
        read_firewall_actions(
            start_date,
            end_date,
        )
    )

    pdf, report_id = generate_report(
        alerts=alerts,
        actions=actions,
        start_date=start_date,
        end_date=end_date,
        severity=severity,
        include_tests=include_tests,
        invalid_alerts=invalid_alerts,
        firewall_note=firewall_note,
    )

    return StreamingResponse(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{report_id}.pdf"'
            ),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
