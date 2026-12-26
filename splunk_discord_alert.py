import getpass
import hashlib
import json
import logging
import os
import time
from pathlib import Path

import requests
import urllib3
from dotenv import load_dotenv

import db

BASE_DIR = Path(__file__).parent
RULES_FILE = BASE_DIR / "rules.json"
LOG_FILE = BASE_DIR / "alert_engine.log"

load_dotenv(BASE_DIR / ".env")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(),
    ],
)

SPLUNK_URL = os.getenv("SPLUNK_URL", "https://localhost:8089").rstrip("/")
SPLUNK_USER = os.getenv("SPLUNK_USER", "admin")
SPLUNK_PASS = os.getenv("SPLUNK_PASS") or getpass.getpass("Enter your Splunk password: ")
DISCORD_WEBHOOK = os.getenv("DISCORD_WEBHOOK", "")
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL_SECONDS", "15"))

SPLUNK_CA_CERT = os.getenv("SPLUNK_CA_CERT", "").strip()
VERIFY_SSL_RAW = os.getenv("SPLUNK_VERIFY_SSL", "false").lower()
if SPLUNK_CA_CERT:
    VERIFY_SSL = SPLUNK_CA_CERT
elif VERIFY_SSL_RAW in ("1", "true", "yes"):
    VERIFY_SSL = True
else:
    VERIFY_SSL = False
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    logging.warning("SPLUNK_VERIFY_SSL is set to false (lab mode only). Set SPLUNK_CA_CERT for TLS verification.")


def load_rules():
    with open(RULES_FILE, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def hash_event(rule_id, event_dict):
    payload = f"{rule_id}|{json.dumps(event_dict, sort_keys=True)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def request_with_retry(method, url, max_retries=3, backoff=2, **kwargs):
    last_exc = None
    for attempt in range(1, max_retries + 1):
        try:
            resp = requests.request(method, url, **kwargs)
            resp.raise_for_status()
            return resp
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < max_retries:
                sleep_time = backoff ** attempt
                logging.warning("Request failed (%s/%s): %s. Retrying in %ss...", attempt, max_retries, exc, sleep_time)
                time.sleep(sleep_time)
    raise last_exc


def query_splunk(spl_query, earliest="-5m"):
    endpoint = f"{SPLUNK_URL}/services/search/jobs/export"
    data = {
        "search": spl_query,
        "output_mode": "json",
        "earliest_time": earliest,
        "latest_time": "now",
    }
    resp = request_with_retry(
        "POST",
        endpoint,
        auth=(SPLUNK_USER, SPLUNK_PASS),
        data=data,
        verify=VERIFY_SSL,
        timeout=30,
    )
    events = []
    for line in resp.text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if "result" in obj:
                events.append(obj["result"])
        except json.JSONDecodeError:
            continue
    return events


def format_discord_embed(rule, event):
    fields = []
    for key in ("_time", "ComputerName", "User", "TargetUserName", "SubjectUserName", "IpAddress", "DestinationIp", "DestinationPort", "EventCode", "Message", "CommandLine", "ParentImage", "TaskName", "count", "fail_count", "success_count"):
        val = event.get(key)
        if val is not None and str(val).strip() != "":
            val_str = str(val)
            if len(val_str) > 950:
                val_str = val_str[:947] + "..."
            inline = key not in ("Message", "CommandLine", "ParentImage")
            if key in ("Message", "CommandLine"):
                val_str = f"```{val_str}```"
            fields.append({"name": key, "value": val_str, "inline": inline})

    return {
        "title": f"{rule['severity']}: {rule['name']} ({rule.get('mitre_id', 'N/A')})",
        "color": rule.get("color", 15158332),
        "fields": fields[:10],
        "footer": {"text": f"Rule ID: {rule['id']} | Telemetry: {rule.get('telemetry', 'Splunk')}"},
    }


def send_discord_alert(rule, event):
    if not DISCORD_WEBHOOK:
        logging.warning("DISCORD_WEBHOOK not set; alert stored in SQLite only.")
        return False
    payload = {"embeds": [format_discord_embed(rule, event)]}
    try:
        request_with_retry("POST", DISCORD_WEBHOOK, json=payload, timeout=15)
        db.update_health("discord", "ONLINE", "Webhook delivery OK")
        return True
    except Exception as exc:
        logging.error("Discord delivery failed for %s: %s", rule["name"], exc)
        db.update_health("discord", "DEGRADED", str(exc)[:200])
        return False


def check_rule(rule):
    events = query_splunk(rule["query"])
    db.update_checkpoint(rule["id"])
    new_count = 0
    for ev in events:
        ev_hash = hash_event(rule["id"], ev)
        if db.is_seen(ev_hash):
            continue
        db.record_alert(ev_hash, rule, ev)
        send_discord_alert(rule, ev)
        new_count += 1
        logging.info("ALERT STORED & SENT: %s (%s)", rule["name"], rule["id"])
    return new_count


def main():
    db.init_db()
    rules = load_rules()
    logging.info("Upgraded SOC Alert Engine started (%d MITRE rules loaded from rules.json).", len(rules))
    db.update_health("alert_engine", "ONLINE", f"{len(rules)} active rules")

    while True:
        cycle_ok = True
        for rule in rules:
            try:
                check_rule(rule)
            except Exception as exc:
                cycle_ok = False
                logging.error("[%s] %s: %s", rule["id"], rule["name"], exc)
                db.update_health("splunk", "DEGRADED", str(exc)[:200])
        if cycle_ok:
            db.update_health("splunk", "ONLINE", f"Polled {len(rules)} rules cleanly")
            db.update_health("alert_engine", "ONLINE", f"Polling every {POLL_INTERVAL}s")
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()