#!/usr/bin/env python3
"""
Elastic -> Shuffle forwarder.

Polls Elastic Security for new detection alerts and forwards each one to a Shuffle webhook.
All decisions (VirusTotal lookup, blocking the IP, sending the email) happen inside Shuffle.

Settings come from a .env file next to this script (never put passwords in the code):

    ELASTIC_PASSWORD=...
    SHUFFLE_WEBHOOK=http://localhost:3001/api/v1/hooks/webhook_xxxxxxxx
    # optional: ELASTIC_URL, ELASTIC_USER, CHECK_EVERY_SECONDS, LOOKBACK_HOURS, COOLDOWN_MINUTES
"""
import ipaddress
import json
import os
import time
from datetime import datetime, timedelta, timezone

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env(path):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env(os.path.join(HERE, ".env"))

ELASTIC_URL = os.environ.get("ELASTIC_URL", "https://localhost:9200/.internal.alerts-security.alerts-*/_search")
ELASTIC_USER = os.environ.get("ELASTIC_USER", "elastic")
ELASTIC_PASSWORD = os.environ.get("ELASTIC_PASSWORD", "")
SHUFFLE_WEBHOOK = os.environ.get("SHUFFLE_WEBHOOK", "")
CHECK_EVERY_SECONDS = int(os.environ.get("CHECK_EVERY_SECONDS", "60"))
LOOKBACK_HOURS = int(os.environ.get("LOOKBACK_HOURS", "24"))
COOLDOWN_SECONDS = int(os.environ.get("COOLDOWN_MINUTES", "15")) * 60   # same IP + same rule: once per window
SEEN_FILE = os.path.join(HERE, "seen_alerts.json")                       # survives restarts (no duplicate emails)

last_sent = {}


def load_seen():
    try:
        with open(SEEN_FILE, encoding="utf-8") as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def save_seen(seen):
    try:
        with open(SEEN_FILE, "w", encoding="utf-8") as f:
            json.dump(sorted(seen)[-5000:], f)
    except OSError as e:
        print(f"warning: could not save {SEEN_FILE}: {e}")


def get_field(doc, dotted_name):
    """Read a field whether Elastic stored it flat ("source.ip") or nested ({"source": {"ip": ...}})."""
    if dotted_name in doc:
        return doc[dotted_name]
    current = doc
    for part in dotted_name.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def first(value):
    """Elastic sometimes returns a list for a single value."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(str(ip)).is_global
    except ValueError:
        return False


def build_payload(hit):
    src = hit["_source"]
    ip = first(get_field(src, "source.ip")) or ""
    return {
        "alert_id": hit["_id"],
        "rule": first(get_field(src, "kibana.alert.rule.name")) or "Unknown Alert",
        "severity": first(get_field(src, "kibana.alert.severity")) or "unknown",
        "risk_score": first(get_field(src, "kibana.alert.risk_score")),
        "reason": first(get_field(src, "kibana.alert.reason")) or "",
        "user": first(get_field(src, "user.name")) or "unknown",
        "action": first(get_field(src, "event.action")) or "",
        "ip": ip,
        "ip_is_public": is_public_ip(ip),          # lets Shuffle skip VirusTotal for private / missing IPs
        "timestamp": first(get_field(src, "@timestamp")) or "",
        "sha256": first(get_field(src, "file.hash.sha256")) or "",
    }


def check_elastic_and_forward(seen):
    lookback = datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)
    query = {
        "size": 100,
        "sort": [{"@timestamp": "asc"}],
        "query": {"bool": {
            "must": [{"match": {"event.kind": "signal"}}],
            "filter": [{"range": {"@timestamp": {"gte": lookback.strftime("%Y-%m-%dT%H:%M:%S.000Z")}}}],
        }},
    }
    try:
        r = requests.get(ELASTIC_URL, json=query, verify=False, auth=(ELASTIC_USER, ELASTIC_PASSWORD), timeout=30)
        r.raise_for_status()
        hits = r.json().get("hits", {}).get("hits", [])
    except Exception as e:
        print(f"[{datetime.now():%H:%M:%S}] Error checking Elastic: {e}")
        return

    changed = False
    for hit in hits:
        if hit["_id"] in seen:
            continue
        payload = build_payload(hit)
        key = (payload["ip"], payload["rule"], payload["user"])
        seen.add(hit["_id"])
        changed = True
        if time.time() - last_sent.get(key, 0) < COOLDOWN_SECONDS:
            continue                                  # duplicate of something we just forwarded
        last_sent[key] = time.time()

        try:
            resp = requests.post(SHUFFLE_WEBHOOK, json=payload, timeout=15)
            print(f"[{datetime.now():%H:%M:%S}] Forwarded: {payload['rule']} | user={payload['user']} "
                  f"| ip={payload['ip'] or '-'} -> Shuffle HTTP {resp.status_code}")
            time.sleep(15)
        except Exception as e:
            print(f"[{datetime.now():%H:%M:%S}] Error sending to Shuffle: {e}")
            seen.discard(hit["_id"])                  # try again next round
            last_sent.pop(key, None)
    if changed:
        save_seen(seen)


if __name__ == "__main__":
    if not SHUFFLE_WEBHOOK or not ELASTIC_PASSWORD:
        raise SystemExit("Missing SHUFFLE_WEBHOOK or ELASTIC_PASSWORD. Put them in a .env file next to this script.")
    seen_alerts = load_seen()
    print(f"Elastic -> Shuffle forwarder running (every {CHECK_EVERY_SECONDS}s, {len(seen_alerts)} alerts already handled).")
    while True:
        check_elastic_and_forward(seen_alerts)
        time.sleep(CHECK_EVERY_SECONDS)
