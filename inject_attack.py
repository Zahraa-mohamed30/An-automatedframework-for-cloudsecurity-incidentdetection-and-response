#!/usr/bin/env python3
"""
Attack injector: takes a CloudTrail attack dataset from Splunk's attack_data repo and replays it into
your environment as if it happened now (or at a time you choose).

What it rewrites so it blends with the normal logs from cloudtrail_gen.py:
  - accountId / ARNs   -> ACCOUNT          - awsRegion -> REGION
  - eventTime          -> shifted (keeps the original gaps between events)
  - eventID/requestID  -> fresh UUIDs
  - (optional) victim  -> one of your personas, via --as
What it keeps on purpose: the attacker's sourceIPAddress / userAgent (that is what makes it detectable).

It also writes a labels file (eventIDs of the injected attack events) so you can measure detection later.

Usage:
  python inject_attack.py --list
  python inject_attack.py brute_force --s3
  python inject_attack.py create_access_key --as ahmed --at "2026-12-13 03:10" --s3
  python inject_attack.py path/to/local_file.json --out ./out
"""
import argparse
import json
import os
import sys
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone



def _load_generator():
    """Find the generator file next to this script, whatever its name is (even with a hyphen)."""
    import glob
    import importlib.util
    here = os.path.dirname(os.path.abspath(__file__))
    marker = "CloudTrail normal-activity generator"
    candidates = [f for f in sorted(glob.glob(os.path.join(here, "*.py")))
                  if os.path.abspath(f) != os.path.abspath(__file__)]
    for f in candidates:
        try:
            with open(f, encoding="utf-8") as fh:
                if marker in fh.read(2000):
                    spec = importlib.util.spec_from_file_location("cloudtrail_gen_loaded", f)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    return mod
        except (OSError, UnicodeDecodeError):
            continue
    sys.exit("Could not find the generator file next to inject_attack.py "
             "(a .py file whose docstring starts with 'CloudTrail normal-activity generator').")


g = _load_generator()

RAW = "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/"
DATASETS = {
    "brute_force":         "T1110.003/aws_mulitple_failed_console_login/aws_cloudtrail.json",
    "create_access_key":   "T1078/aws_createaccesskey/aws_cloudtrail_events.json",
    "create_login_profile": "T1078/aws_createloginprofile/aws_cloudtrail_events.json",
    "iam_discovery":       "T1087.004/aws_iam_discovery_sequence/aws_iam_discovery_sequence.json",
    "exfil_datasync":      "T1119/aws_exfil_datasync/cloudtrail.json",
    "concurrent_sessions": "T1185/aws_concurrent_sessions_from_different_ips/cloudtrail.json",
    "delete_policy":       "T1098/aws_iam_delete_policy/aws_iam_delete_policy.json",
    "password_policy":     "T1201/aws_password_policy/cloudtrail.json",
    "stop_cloudtrail":     "T1562.008/stop_delete_cloudtrail/aws_cloudtrail_events.json",
    "update_cloudtrail":   "T1562.008/update_cloudtrail/aws_cloudtrail_events.json",
    "mfa_disabled":        "T1621/aws_mfa_disabled/cloudtrail.json",
    "mfa_registered":      "T1556.006/aws_new_mfa_method_registered_for_user/cloudtrail.json",
    "policy_version":      "T1078/aws_create_policy_version/aws_cloudtrail_events.json",
    "set_default_policy":  "T1078/aws_setdefaultpolicyversion/aws_cloudtrail_events.json",
    "role_external_trust": "T1098.003/aws_iam_role_created_with_external_trust/aws_iam_role_created_with_external_trust.json",
    "group_deletion":      "T1098/aws_iam_successful_group_deletion/aws_iam_successful_group_deletion.json",
}
TS = "%Y-%m-%dT%H:%M:%SZ"


def load_events(src):
    """src = shortcut name, URL, or local path. Returns list of CloudTrail records (dicts)."""
    if src in DATASETS:
        src = RAW + DATASETS[src]
    if src.startswith("http"):
        with urllib.request.urlopen(src, timeout=60) as r:
            text = r.read().decode("utf-8", "replace")
    else:
        with open(src, encoding="utf-8") as f:
            text = f.read()
    text = text.strip()
    if text.startswith("version https://git-lfs"):
        sys.exit("This is a Git LFS pointer, not real data. Use the shortcut name or the media.githubusercontent.com URL.")
    if text.startswith("{\"Records\"") or text.startswith("[") or text.startswith("{\n"):
        try:
            obj = json.loads(text)
            items = obj["Records"] if isinstance(obj, dict) and "Records" in obj else obj
            items = items if isinstance(items, list) else [items]
        except json.JSONDecodeError:
            items = [json.loads(l) for l in text.splitlines() if l.strip()]
    else:
        items = [json.loads(l) for l in text.splitlines() if l.strip()]
    recs = [e for e in items if isinstance(e, dict) and "eventName" in e and "eventTime" in e]
    skipped = len(items) - len(recs)
    if skipped:
        print(f"warning: skipped {skipped} items that are not CloudTrail records")
    if not recs:
        sys.exit("no CloudTrail records found (this dataset may be another format, e.g. OCSF / Security Lake)")
    return recs


def primary_user(recs):
    c = Counter(r.get("userIdentity", {}).get("userName") for r in recs if r.get("userIdentity", {}).get("userName"))
    return c.most_common(1)[0][0] if c else None


def remap(recs, at, as_user, duration_cap):
    recs = sorted(recs, key=lambda r: r["eventTime"])
    t0 = datetime.strptime(recs[0]["eventTime"], TS)
    t1 = datetime.strptime(recs[-1]["eventTime"], TS)
    span = t1 - t0
    squeeze = 1.0
    if duration_cap and span.total_seconds() > duration_cap:
        squeeze = duration_cap / span.total_seconds()      # compress long gaps (e.g. days -> hours)
    if at is None:      # attack ends "now" so it looks like it just happened
        at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=span.total_seconds() * squeeze) \
             - timedelta(seconds=30)

    old_accounts = {r.get("recipientAccountId") for r in recs} | {r.get("userIdentity", {}).get("accountId") for r in recs}
    old_accounts.discard(None)
    old_regions = {r.get("awsRegion") for r in recs if r.get("awsRegion")}
    victim = primary_user(recs)
    persona = next((p for p in g.PERSONAS if p.name == as_user), None) if as_user else None
    if as_user and not persona:
        sys.exit(f"unknown persona {as_user}; choose from: " + ", ".join(p.name for p in g.PERSONAS))

    out = []
    for r in recs:
        s = json.dumps(r)
        for acc in old_accounts:
            s = s.replace(acc, g.ACCOUNT)
        for reg in old_regions:
            s = s.replace(reg, g.REGION)
        if persona and victim:
            s = s.replace(f"user/{victim}", f"user/{persona.name}").replace(f'"userName": "{victim}"',
                                                                            f'"userName": "{persona.name}"')
        n = json.loads(s)
        dt = datetime.strptime(r["eventTime"], TS) - t0
        n["eventTime"] = (at + timedelta(seconds=dt.total_seconds() * squeeze)).strftime(TS)
        n["eventID"] = str(uuid.uuid4())
        if "requestID" in n:
            n["requestID"] = str(uuid.uuid4())
        n.setdefault("recipientAccountId", g.ACCOUNT)
        out.append(n)
    return out, victim


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", nargs="?", help="shortcut name, URL, or local file")
    ap.add_argument("--list", action="store_true", help="show shortcut names")
    ap.add_argument("--as", dest="as_user", help="rename the victim to one of your personas (e.g. ahmed)")
    ap.add_argument("--at", help='attack start, Cairo time "YYYY-MM-DD HH:MM" (default: ends right now)')
    ap.add_argument("--max-duration", type=int, default=3600, help="compress the attack to at most N seconds (default 3600)")
    ap.add_argument("--out")
    ap.add_argument("--s3", action="store_true")
    ap.add_argument("--labels", default="attack_labels.jsonl")
    a = ap.parse_args()

    if a.list or not a.dataset:
        for k, v in DATASETS.items():
            print(f"{k:22s} {v}")
        return
    if not a.out and not a.s3:
        ap.error("choose --out DIR and/or --s3")

    at = None
    if a.at:
        at = datetime.strptime(a.at, "%Y-%m-%d %H:%M").replace(tzinfo=g.TZ).astimezone(timezone.utc)

    recs = load_events(a.dataset)
    events, victim = remap(recs, at, a.as_user, a.max_duration)
    sink = g.Sink(a.out, a.s3)
    sink.write(events)

    with open(a.labels, "a", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps({"eventID": e["eventID"], "eventTime": e["eventTime"], "eventName": e["eventName"],
                                "sourceIPAddress": e.get("sourceIPAddress"), "dataset": a.dataset}) + "\n")
    ips = Counter(e.get("sourceIPAddress") for e in events).most_common(3)
    print(f"injected {len(events)} attack events ({events[0]['eventTime']} -> {events[-1]['eventTime']} UTC)")
    print(f"original victim: {victim}" + (f"  -> now: {a.as_user}" if a.as_user else ""))
    print(f"attacker IPs: {ips}")
    print(f"labels appended to {a.labels}")


if __name__ == "__main__":
    main()
