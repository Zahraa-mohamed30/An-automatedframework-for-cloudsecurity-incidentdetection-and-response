from flask import Flask, request, jsonify
from datetime import datetime, timezone
from urllib.parse import quote
import ipaddress
import os

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)


def load_env(path):
    """Read ELASTIC_PASSWORD (and friends) from a .env file next to this script, if there is one."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

# ---------------- الإعدادات ----------------
ALLOWLIST = {"8.8.8.8", "1.1.1.1"}
ES_BASE = os.environ.get("ES_BASE", "https://localhost:9200")
ES_INDEX = "blocked-ips"
ES_AUTH = ("elastic", os.environ.get("ELASTIC_PASSWORD", ""))
ALERTS_INDEX = ".internal.alerts-security.alerts-*"
VT_THRESHOLD = int(os.environ.get("VT_THRESHOLD", "4"))          # block if more than N VirusTotal engines flag the IP
ALERT_THRESHOLD = int(os.environ.get("ALERT_THRESHOLD", "20"))   # block if the IP caused more than N alerts ...
ALERT_WINDOW_MIN = int(os.environ.get("ALERT_WINDOW_MIN", "60")) # ... in the last N minutes
# -------------------------------------------
# قايمة الحظر بقت كلها في Elasticsearch: كل IP محظور = document اسمه نفس الـ IP (فمفيش تكرار).


def es_get(ip):
    """Return True if this IP is already blocked, False if not, None if Elasticsearch is not reachable."""
    try:
        r = requests.get(f"{ES_BASE}/{ES_INDEX}/_doc/{quote(ip, safe='')}",
                         auth=ES_AUTH, verify=False, timeout=5)
        if r.status_code == 200:
            return True
        if r.status_code == 404:
            return False
        print(f"Elastic lookup returned HTTP {r.status_code}")
        return None
    except Exception as e:
        print(f"Could not reach Elastic: {e}")
        return None


def count_alerts(ip):
    """How many detection alerts did this source IP cause in the last ALERT_WINDOW_MIN minutes? None if unknown."""
    try:
        r = requests.post(
            f"{ES_BASE}/{ALERTS_INDEX}/_count",
            json={"query": {"bool": {"filter": [
                {"term": {"source.ip": ip}},
                {"range": {"@timestamp": {"gte": f"now-{ALERT_WINDOW_MIN}m"}}},
            ]}}},
            auth=ES_AUTH, verify=False, timeout=10,
        )
        if r.status_code == 200:
            return int(r.json().get("count", 0))
        print(f"Alert count returned HTTP {r.status_code}")
        return None
    except Exception as e:
        print(f"Could not count alerts: {e}")
        return None


def es_put(ip, attack_type, reasons=None, alert_count=None, vt_malicious=None):
    """Record the block in Elasticsearch. Returns True on success."""
    try:
        r = requests.put(
            f"{ES_BASE}/{ES_INDEX}/_doc/{quote(ip, safe='')}",
            json={
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "ip": ip,
                "type": attack_type,
                "action": "blocked",
                "reason": "; ".join(reasons or []),
                "alert_count": alert_count,
                "vt_malicious": vt_malicious,
            },
            auth=ES_AUTH, verify=False, timeout=5,
        )
        print(f"Logged to Elastic (HTTP {r.status_code})")
        return r.status_code in (200, 201)
    except Exception as e:
        print(f"Could not log to Elastic: {e}")
        return False


@app.route('/api/firewall/block', methods=['POST'])
def block_ip():
    data = request.get_json(silent=True) or {}
    ip_to_block = str(data.get('ip', '')).strip()
    attack_type = data.get('type', 'Unknown Attack')

    # 1) لازم يكون IP حقيقي (ده كمان بيمنع أي أوامر خبيثة)
    try:
        ip = ipaddress.ip_address(ip_to_block)
    except ValueError:
        return jsonify({"status": "rejected", "message": "not a valid IP"}), 400

    # 2) مش بنحظر IPs داخلية (شبكتنا) ولا localhost
    if ip.is_private or ip.is_loopback or ip.is_reserved:
        return jsonify({"status": "rejected", "message": "internal IP, not blocked"}), 400

    # 3) مش بنحظر IPs في الـ allowlist
    if ip_to_block in ALLOWLIST:
        return jsonify({"status": "rejected", "message": "IP is in allowlist"}), 400

    # 4) قرار الحظر: لو VirusTotal قال خبيث (أكتر من VT_THRESHOLD) أو الـ IP عمل أكتر من ALERT_THRESHOLD alert في وقت قليل
    vt = data.get('vt_malicious')
    try:
        vt = int(vt) if vt not in (None, "") else None
    except (TypeError, ValueError):
        vt = None
    alerts = count_alerts(ip_to_block)

    reasons = []
    if vt is not None and vt > VT_THRESHOLD:
        reasons.append(f"VirusTotal: {vt} engines flagged it malicious (threshold {VT_THRESHOLD})")
    if alerts is not None and alerts > ALERT_THRESHOLD:
        reasons.append(f"Suspicious activity: {alerts} alerts in the last {ALERT_WINDOW_MIN} minutes (threshold {ALERT_THRESHOLD})")

    if not reasons:
        return jsonify({"status": "not_blocked", "blocked": False, "vt_malicious": vt, "alert_count": alerts,
                        "message": "below thresholds, IP not blocked"}), 200

    already = es_get(ip_to_block)
    if already is None:
        return jsonify({"status": "error", "message": "Elasticsearch not reachable, IP not recorded"}), 502
    if not already and not es_put(ip_to_block, attack_type, reasons, alerts, vt):
        return jsonify({"status": "error", "message": "could not record the block in Elasticsearch"}), 502

    print("-" * 50)
    print("[PredatorSec Active Response]")
    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Action: BLOCK IP")
    print(f"Target IP: {ip_to_block}")
    print(f"Attack Type: {attack_type}")
    print(f"Reason: {'; '.join(reasons)}")
    print("Status:", "already blocked" if already else "added to blocklist")
    print("-" * 50)

    return jsonify({"status": "success", "blocked": True, "reason": "; ".join(reasons),
                    "vt_malicious": vt, "alert_count": alerts,
                    "message": f"IP {ip_to_block} blocked in PredatorSec Firewall"}), 200


@app.route('/api/firewall/list', methods=['GET'])
def list_blocked():
    try:
        r = requests.get(f"{ES_BASE}/{ES_INDEX}/_search?size=1000", auth=ES_AUTH, verify=False, timeout=5)
        r.raise_for_status()
        return jsonify({h["_id"]: h["_source"] for h in r.json()["hits"]["hits"]})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 502


if __name__ == '__main__':
    if not ES_AUTH[1]:
        raise SystemExit("ELASTIC_PASSWORD is not set. Put it in the .env file next to this script, or export it.")
    # السيرفر هيشتغل على بورت 5000
    app.run(host='0.0.0.0', port=5000)
