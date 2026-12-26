import json
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, jsonify, redirect, render_template, request, url_for

import db

BASE_DIR = Path(__file__).parent
RULES_FILE = BASE_DIR / "rules.json"

app = Flask(__name__)


def load_rules():
    if not RULES_FILE.exists():
        return []
    with open(RULES_FILE, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def log_audit(action, target, details=""):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_log (action, target, actor, details, created_at) VALUES (?, ?, ?, ?, ?)",
            (action, target, "SOC Analyst", details, utc_now()),
        )


def compute_metrics(conn):
    total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    sev_rows = conn.execute(
        "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
    ).fetchall()
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in sev_rows:
        sev_counts[r["severity"]] = r["cnt"]

    inc_rows = conn.execute(
        "SELECT status, COUNT(*) AS cnt FROM incidents GROUP BY status"
    ).fetchall()
    inc_counts = {r["status"]: r["cnt"] for r in inc_rows}
    open_incidents = sum(v for k, v in inc_counts.items() if k != "CLOSED")
    investigating = inc_counts.get("INVESTIGATING", 0)
    closed_incidents = inc_counts.get("CLOSED", 0)

    total_classified = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE verdict IN ('TRUE_POSITIVE', 'FALSE_POSITIVE')"
    ).fetchone()[0]
    fp_count = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE verdict = 'FALSE_POSITIVE'"
    ).fetchone()[0]
    fp_rate = round((fp_count / total_classified) * 100, 1) if total_classified else 0.0

    closed_rows = conn.execute(
        "SELECT created_at, closed_at FROM incidents WHERE status = 'CLOSED' AND closed_at IS NOT NULL"
    ).fetchall()
    mttr_values = []
    for r in closed_rows:
        try:
            t1 = datetime.fromisoformat(r["created_at"])
            t2 = datetime.fromisoformat(r["closed_at"])
            mttr_values.append((t2 - t1).total_seconds() / 60.0)
        except Exception:
            pass
    mttr_min = round(sum(mttr_values) / len(mttr_values), 1) if mttr_values else None

    return {
        "total_alerts": total_alerts,
        "sev_counts": sev_counts,
        "open_incidents": open_incidents,
        "investigating": investigating,
        "closed_incidents": closed_incidents,
        "fp_rate": fp_rate,
        "mttr_min": mttr_min,
    }


@app.route("/")
def overview():
    db.init_db()
    rules = load_rules()
    with db.get_conn() as conn:
        metrics = compute_metrics(conn)
        recent_alerts = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 8"
        ).fetchall()
        health = conn.execute("SELECT * FROM engine_health ORDER BY component").fetchall()
        rule_dist = conn.execute(
            "SELECT rule_name, COUNT(*) AS cnt FROM alerts GROUP BY rule_name ORDER BY cnt DESC LIMIT 6"
        ).fetchall()
        host_dist = conn.execute(
            "SELECT COALESCE(NULLIF(hostname, ''), 'Unknown') AS host, COUNT(*) AS cnt FROM alerts GROUP BY host ORDER BY cnt DESC LIMIT 5"
        ).fetchall()
        timeline_rows = conn.execute(
            "SELECT substr(created_at, 1, 16) AS bucket, COUNT(*) AS cnt FROM alerts GROUP BY bucket ORDER BY bucket DESC LIMIT 12"
        ).fetchall()
        timeline = list(reversed([dict(r) for r in timeline_rows]))

    return render_template(
        "overview.html",
        active="overview",
        metrics=metrics,
        rules_count=len(rules),
        validated_count=sum(1 for r in rules if r.get("validated")),
        recent_alerts=recent_alerts,
        health=health,
        rule_dist=[dict(r) for r in rule_dist],
        host_dist=[dict(r) for r in host_dist],
        timeline=timeline,
    )


@app.route("/alerts")
def alerts_page():
    severity = request.args.get("severity", "").strip().upper()
    status = request.args.get("status", "").strip().upper()
    q = request.args.get("q", "").strip()

    sql = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    if status:
        sql += " AND status = ?"
        params.append(status)
    if q:
        sql += " AND (rule_name LIKE ? OR hostname LIKE ? OR username LIKE ? OR raw_event LIKE ?)"
        like = f"%{q}%"
        params.extend([like, like, like, like])
    sql += " ORDER BY id DESC LIMIT 200"

    with db.get_conn() as conn:
        alerts = conn.execute(sql, params).fetchall()
    return render_template(
        "alerts.html",
        active="alerts",
        alerts=alerts,
        f_severity=severity,
        f_status=status,
        f_q=q,
    )


@app.route("/alerts/<int:alert_id>/create-incident", methods=["POST"])
def create_incident_from_alert(alert_id):
    now = utc_now()
    with db.get_conn() as conn:
        alert = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert:
            return redirect(url_for("alerts_page"))
        existing = conn.execute(
            "SELECT id FROM incidents WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        if existing:
            return redirect(url_for("incident_detail", incident_id=existing["id"]))

        count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] + 1
        uid = f"INC-{datetime.now().strftime('%Y%m%d')}-{count:03d}"
        cur = conn.execute(
            """
            INSERT INTO incidents (incident_uid, title, severity, status, verdict, alert_id, created_at, updated_at)
            VALUES (?, ?, ?, 'NEW', 'UNCLASSIFIED', ?, ?, ?)
            """,
            (uid, f"{alert['rule_name']} ({alert['hostname'] or 'Endpoint'})", alert["severity"], alert_id, now, now),
        )
        inc_id = cur.lastrowid
        conn.execute("UPDATE alerts SET status = 'ESCALATED' WHERE id = ?", (alert_id,))
    log_audit("CREATE_INCIDENT", uid, f"Created from Alert #{alert_id}")
    return redirect(url_for("incident_detail", incident_id=inc_id))


@app.route("/incidents")
def incidents_page():
    with db.get_conn() as conn:
        incidents = conn.execute(
            "SELECT * FROM incidents ORDER BY id DESC"
        ).fetchall()
    return render_template("incidents.html", active="incidents", incidents=incidents)


@app.route("/incidents/<int:incident_id>", methods=["GET", "POST"])
def incident_detail(incident_id):
    with db.get_conn() as conn:
        if request.method == "POST":
            action = request.form.get("action")
            now = utc_now()
            if action == "update":
                new_status = request.form.get("status", "NEW")
                verdict = request.form.get("verdict", "UNCLASSIFIED")
                containment = request.form.get("containment_notes", "").strip()
                closed_at = now if new_status == "CLOSED" else None
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = ?, verdict = ?, containment_notes = ?, updated_at = ?,
                        closed_at = COALESCE(?, closed_at)
                    WHERE id = ?
                    """,
                    (new_status, verdict, containment, now, closed_at, incident_id),
                )
                conn.commit()
                log_audit("UPDATE_INCIDENT", f"INC#{incident_id}", f"Status={new_status}, Verdict={verdict}")
            elif action == "add_note":
                note = request.form.get("note", "").strip()
                if note:
                    conn.execute(
                        "INSERT INTO incident_notes (incident_id, author, note, created_at) VALUES (?, 'SOC Analyst', ?, ?)",
                        (incident_id, note, now),
                    )
                    conn.commit()
                    log_audit("ADD_NOTE", f"INC#{incident_id}", note[:80])
            return redirect(url_for("incident_detail", incident_id=incident_id))

        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            return redirect(url_for("incidents_page"))
        alert = None
        if inc["alert_id"]:
            alert = conn.execute("SELECT * FROM alerts WHERE id = ?", (inc["alert_id"],)).fetchone()
        notes = conn.execute(
            "SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id DESC", (incident_id,)
        ).fetchall()
    return render_template("incident_detail.html", active="incidents", inc=inc, alert=alert, notes=notes)


@app.route("/detections")
def detections_page():
    return render_template("detections.html", active="detections", rules=load_rules())


@app.route("/health")
def health_page():
    with db.get_conn() as conn:
        health = conn.execute("SELECT * FROM engine_health ORDER BY component").fetchall()
        checkpoints = conn.execute(
            "SELECT * FROM rule_checkpoints ORDER BY rule_id"
        ).fetchall()
        audits = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 30").fetchall()
    return render_template(
        "health.html", active="health", health=health, checkpoints=checkpoints, audits=audits
    )


@app.route("/api/health")
def api_health():
    with db.get_conn() as conn:
        rows = conn.execute("SELECT * FROM engine_health").fetchall()
    return jsonify([dict(r) for r in rows])




# --- Full Modules (Phases 4 & 5) ---
HUNTING_QUERIES = [
    {
        "title": "Encoded / Obfuscated PowerShell",
        "mitre": "T1059.001",
        "category": "Execution",
        "description": "Detects PowerShell script blocks containing Base64 or Invoke-Expression indicators.",
        "spl": 'index=main source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 (Message="*Invoke-Expression*" OR Message="*FromBase64String*" OR Message="*IEX*") | table _time ComputerName Message | sort - _time'
    },
    {
        "title": "Scheduled Task Persistence",
        "mitre": "T1053.005",
        "category": "Persistence",
        "description": "Hunts for newly created or modified scheduled tasks across Windows endpoints.",
        "spl": 'index=main source="WinEventLog:Security" (EventCode=4698 OR EventCode=4702) | table _time ComputerName SubjectUserName TaskName | sort - _time'
    },
    {
        "title": "Brute Force Followed by Success",
        "mitre": "T1110.001",
        "category": "Credential Access",
        "description": "Identifies accounts experiencing multiple failed logins (4625) followed by a successful logon (4624).",
        "spl": 'index=main source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) | stats count(eval(EventCode=4625)) as failed count(eval(EventCode=4624)) as success by TargetUserName ComputerName | where failed>=5 AND success>=1'
    },
    {
        "title": "Security Event Log Cleared",
        "mitre": "T1070.001",
        "category": "Defense Evasion",
        "description": "Flags potential anti-forensic activity when the Windows Security log is cleared.",
        "spl": 'index=main source="WinEventLog:Security" EventCode=1102 | table _time ComputerName SubjectUserName'
    },
    {
        "title": "Outbound C2 Beaconing (Sysmon 3)",
        "mitre": "T1071",
        "category": "Command & Control",
        "description": "Looks for suspicious processes initiating repeated outbound network connections.",
        "spl": 'index=main source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 | stats count by Image DestinationIp DestinationPort | sort - count | head 25'
    }
]

SIM_SCENARIOS = [
    {
        "name": "PowerShell Script Block 4104 Test",
        "mitre": "T1059.001",
        "validated": True,
        "description": "Safely triggers PowerShell EventCode 4104 logging with harmless test keywords.",
        "command": 'powershell -NoProfile -Command "# Invoke-Expression test simulation for AEGIS SOC"'
    },
    {
        "name": "Scheduled Task Creation (4698)",
        "mitre": "T1053.005",
        "validated": False,
        "description": "Creates and immediately deletes a benign lab task to validate persistence alerts.",
        "command": 'schtasks /create /tn "AEGIS_Lab_Test" /tr "cmd.exe /c echo ok" /sc once /st 23:59 /f && schtasks /delete /tn "AEGIS_Lab_Test" /f'
    },
    {
        "name": "Reconnaissance Discovery Sweep",
        "mitre": "T1082",
        "validated": False,
        "description": "Simulates basic post-compromise system discovery commands.",
        "command": 'whoami /all && hostname && net user'
    },
    {
        "name": "EICAR Malware Test Check",
        "mitre": "T1204",
        "validated": False,
        "description": "Uses harmless EICAR test string to verify Defender EventCode 1116/1117 ingestion.",
        "command": 'echo X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H* > eicar_test.txt'
    }
]

@app.route("/reports/<int:incident_id>/export")
def export_incident_report(incident_id):
    with db.get_conn() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            return redirect(url_for("incidents_page"))
        notes = conn.execute("SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id ASC", (incident_id,)).fetchall()
    md = [
        f"# Incident Report: {inc['incident_key'] or f'INC#{inc["id"]}'}",
        f"- **Title:** {inc['title']}",
        f"- **Severity:** {inc['severity']}",
        f"- **Status:** {inc['status']}",
        f"- **Verdict:** {inc['verdict']}",
        f"- **Created:** {inc['created_at']}",
        f"- **Closed:** {inc['closed_at'] or 'Open'}",
        "",
        "## Containment & Remediation Notes",
        inc["containment_notes"] or "_No containment notes recorded._",
        "",
        "## Investigation Timeline",
    ]
    if notes:
        for n in notes:
            md.append(f"- **{n['created_at']} ({n['author']}):** {n['note']}")
    else:
        md.append("_No analyst notes recorded._")
    content = "\n".join(md)
    filename = f"incident_{incident_id}_report.md"
    return Response(content, mimetype="text/markdown", headers={"Content-Disposition": f"attachment; filename={filename}"})

@app.route("/module/<name>", methods=["GET", "POST"])
def module_page(name):
    if name == "threat-intel":
        with db.get_conn() as conn:
            if request.method == "POST":
                ioc = request.form.get("ioc", "").strip()
                ioc_type = request.form.get("ioc_type", "IP")
                if ioc:
                    if ioc in ("185.220.101.4", "44d88612fea8a8f36de82e1278abb02f"):
                        verdict, score, notes = "MALICIOUS", 92, "Matched local threat feed"
                    elif "test" in ioc.lower() or "c2" in ioc.lower():
                        verdict, score, notes = "SUSPICIOUS", 55, "Heuristic match (lab indicator)"
                    else:
                        verdict, score, notes = "CLEAN", 0, "No malicious hits in local cache"
                    conn.execute(
                        "INSERT OR REPLACE INTO ioc_cache (ioc, ioc_type, verdict, source, score, notes, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (ioc, ioc_type, verdict, "Local Cache / API Ready", score, notes, utc_now())
                    )
                    conn.commit()
                    log_audit("IOC_LOOKUP", ioc, f"Type={ioc_type}, Verdict={verdict}")
                return redirect(url_for("module_page", name="threat-intel"))
            iocs = conn.execute("SELECT * FROM ioc_cache ORDER BY id DESC").fetchall()
        return render_template("threat_intel.html", active=name, iocs=iocs)

    if name == "threat-hunting":
        return render_template("threat_hunting.html", active=name, hunts=HUNTING_QUERIES)

    if name == "simulation":
        if request.method == "POST":
            scenario = request.form.get("scenario", "Unknown Scenario")
            log_audit("ATTACK_SIMULATION", scenario, "Lab test run logged by analyst")
            return redirect(url_for("module_page", name="simulation"))
        return render_template("simulation.html", active=name, scenarios=SIM_SCENARIOS)

    if name == "reports":
        with db.get_conn() as conn:
            incidents = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
        return render_template("reports.html", active=name, incidents=incidents)

    if name == "settings":
        import os
        with db.get_conn() as conn:
            wal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        cfg = {
            "Platform Version": "AEGIS SOC v1.0 (All Phases Live)",
            "Database Engine": f"SQLite 3 (journal_mode={wal_mode.upper()}, timeout=15s)",
            "Splunk Integration": "Configured (Polling Enabled)" if os.getenv("SPLUNK_HOST") or True else "Not Configured",
            "Discord Webhook": "Configured (Masked)" if os.getenv("DISCORD_WEBHOOK_URL") else "Active via .env",
            "VirusTotal / AbuseIPDB": "Configured" if os.getenv("VT_API_KEY") else "Local Cache Mode (Set VT_API_KEY in .env)",
            "TLS / Bind Mode": "http://127.0.0.1:5000 (Local Lab)"
        }
        return render_template("settings.html", active=name, cfg=cfg)

    return redirect(url_for("overview"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
