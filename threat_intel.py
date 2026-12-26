import json
import os
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

import db

BASE_DIR = Path(__file__).parent
load_dotenv(BASE_DIR / ".env")

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def get_cached(indicator):
    with db.get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM ti_cache WHERE indicator = ?", (indicator,)
        ).fetchone()
    return dict(row) if row else None


def save_cache(indicator, indicator_type, source, verdict, raw_data):
    with db.get_conn() as conn:
        conn.execute(
            """
            INSERT INTO ti_cache (indicator, indicator_type, source, verdict, raw_json, checked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(indicator) DO UPDATE SET
                verdict = excluded.verdict,
                raw_json = excluded.raw_json,
                checked_at = excluded.checked_at
            """,
            (indicator, indicator_type, source, verdict, json.dumps(raw_data), utc_now()),
        )


def check_ip_abuseipdb(ip_addr):
    cached = get_cached(ip_addr)
    if cached:
        return cached

    if not ABUSEIPDB_API_KEY:
        result = {"note": "ABUSEIPDB_API_KEY not configured in .env. Unknown != Clean."}
        save_cache(ip_addr, "IP", "AbuseIPDB", "UNKNOWN", result)
        return get_cached(ip_addr)

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip_addr, "maxAgeInDays": 90},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        score = data.get("abuseConfidenceScore", 0)
        if score >= 75:
            verdict = "MALICIOUS"
        elif score >= 25:
            verdict = "SUSPICIOUS"
        else:
            verdict = "LOW_RISK"
        save_cache(ip_addr, "IP", "AbuseIPDB", verdict, data)
    except Exception as exc:
        save_cache(ip_addr, "IP", "AbuseIPDB", "UNKNOWN", {"error": str(exc)})
    return get_cached(ip_addr)


def check_hash_virustotal(file_hash):
    cached = get_cached(file_hash)
    if cached:
        return cached

    if not VT_API_KEY:
        result = {"note": "VIRUSTOTAL_API_KEY not configured in .env. Unknown != Clean."}
        save_cache(file_hash, "HASH", "VirusTotal", "UNKNOWN", result)
        return get_cached(file_hash)

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": VT_API_KEY},
            timeout=10,
        )
        if resp.status_code == 404:
            save_cache(file_hash, "HASH", "VirusTotal", "UNKNOWN", {"note": "Not found in VirusTotal"})
            return get_cached(file_hash)
        resp.raise_for_status()
        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal = stats.get("malicious", 0)
        susp = stats.get("suspicious", 0)
        if mal >= 3:
            verdict = "MALICIOUS"
        elif mal >= 1 or susp >= 1:
            verdict = "SUSPICIOUS"
        else:
            verdict = "LOW_RISK"
        save_cache(file_hash, "HASH", "VirusTotal", verdict, stats)
    except Exception as exc:
        save_cache(file_hash, "HASH", "VirusTotal", "UNKNOWN", {"error": str(exc)})
    return get_cached(file_hash)