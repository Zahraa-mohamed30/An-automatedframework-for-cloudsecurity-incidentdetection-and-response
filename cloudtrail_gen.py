#!/usr/bin/env python3
"""
CloudTrail normal-activity generator.

Writes CloudTrail-format logs (gzip JSON, {"Records": [...]}) using the real S3 key layout:
  AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/<account>_CloudTrail_<region>_<ts>_<rand>.json.gz

Modes:
  backfill  generate the last N days at once
  live      keep running, emit events as time passes (event times = now)

Output:
  --out DIR        write files to a local folder
  --s3             upload to S3 (LocalStack by default), creates the bucket if missing
  (both can be used together)

Usage:
  python cloudtrail_gen.py backfill --days 14 --out ./out
  python cloudtrail_gen.py backfill --days 14 --s3
  python cloudtrail_gen.py live --s3
"""
import argparse
import gzip
import io
import json
import os
import random
import string
import time
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

ACCOUNT = "000000000000"
REGION = "us-east-1"
BUCKET = "graduation-project-logs-tf"
ENDPOINT = "http://localhost:4566"
TZ = ZoneInfo("Africa/Cairo")          # local (Cairo) time, used for working hours
WEEKEND = {4, 5}                       # Fri, Sat (Mon=0)
ERROR_RATE = 0.03
SCALE = 1.0                            # activity density (1.0 = full, lower = fewer events)

CLI = "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64.ubuntu.22 prompt/off"
CONSOLE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
BOTO = "Boto3/1.34.40 md/Botocore#1.34.40 ua/2.0 os/linux#5.10 lang/python#3.11.8 Botocore/1.34.40"

# --- event catalog: name -> (eventSource, readOnly, param builder) -------------------
BUCKETS = ["app-data", "app-backups", "reports-archive", "etl-landing", "static-assets"]
KEYS = ["reports/2026/q4.csv", "exports/users.json", "config/app.yaml", "backups/db-dump.sql.gz",
        "data/events-001.parquet", "images/logo.png"]
INSTANCES = ["i-0a1b2c3d4e5f60001", "i-0a1b2c3d4e5f60002", "i-0a1b2c3d4e5f60003"]


def rid(n=16):
    return "".join(random.choices(string.ascii_uppercase + string.digits, k=n))


EVENTS = {
    "ListBuckets":        ("s3.amazonaws.com", True,  lambda r: {"Host": "s3.amazonaws.com"}),
    "GetObject":          ("s3.amazonaws.com", True,  lambda r: {"bucketName": r.choice(BUCKETS), "key": r.choice(KEYS)}),
    "PutObject":          ("s3.amazonaws.com", False, lambda r: {"bucketName": r.choice(BUCKETS), "key": r.choice(KEYS)}),
    "ListObjects":        ("s3.amazonaws.com", True,  lambda r: {"bucketName": r.choice(BUCKETS)}),
    "DescribeInstances":  ("ec2.amazonaws.com", True, lambda r: {"instancesSet": {}, "filterSet": {}}),
    "StartInstances":     ("ec2.amazonaws.com", False, lambda r: {"instancesSet": {"items": [{"instanceId": r.choice(INSTANCES)}]}}),
    "StopInstances":      ("ec2.amazonaws.com", False, lambda r: {"instancesSet": {"items": [{"instanceId": r.choice(INSTANCES)}]}}),
    "ListUsers":          ("iam.amazonaws.com", True,  lambda r: None),
    "ListPolicies":       ("iam.amazonaws.com", True,  lambda r: {"scope": "Local"}),
    "GetUser":            ("iam.amazonaws.com", True,  lambda r: {"userName": r.choice(["ahmed", "sara", "admin"])}),
    "CreateUser":         ("iam.amazonaws.com", False, lambda r: {"userName": "contractor-" + str(r.randint(1, 99))}),
    "AttachUserPolicy":   ("iam.amazonaws.com", False, lambda r: {"userName": "contractor-" + str(r.randint(1, 99)),
                                                                    "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
    "DescribeTrails":     ("cloudtrail.amazonaws.com", True, lambda r: {"trailNameList": []}),
    "GetTrailStatus":     ("cloudtrail.amazonaws.com", True, lambda r: {"name": "graduation-cloud-trail"}),
    "GetCallerIdentity":  ("sts.amazonaws.com", True,  lambda r: None),
    "AssumeRole":         ("sts.amazonaws.com", False, lambda r: {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/etl-role",
                                                                   "roleSessionName": "etl-session"}),
    "ConsoleLogin":       ("signin.amazonaws.com", False, lambda r: None),
}


class Persona:
    def __init__(self, name, kind, ip, ua, hours, weights, sessions=(2, 3), per_session=(5, 20),
                 weekend_prob=0.1, hourly=False, daily_at=None, console=False):
        self.name, self.kind, self.ip, self.ua = name, kind, ip, ua
        self.hours, self.weights = hours, weights
        self.sessions, self.per_session = sessions, per_session
        self.weekend_prob, self.hourly, self.daily_at, self.console = weekend_prob, hourly, daily_at, console

    def identity(self, r):
        if self.kind == "role":
            return {
                "type": "AssumedRole",
                "principalId": f"AROA{rid(17)}:{self.name}-session",
                "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{self.name}/{self.name}-session",
                "accountId": ACCOUNT,
                "accessKeyId": "ASIA" + self.key_suffix(),
                "sessionContext": {"sessionIssuer": {"type": "Role", "userName": self.name,
                                                      "arn": f"arn:aws:iam::{ACCOUNT}:role/{self.name}",
                                                      "accountId": ACCOUNT}},
            }
        return {
            "type": "IAMUser",
            "principalId": "AIDA" + self.key_suffix(),
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{self.name}",
            "accountId": ACCOUNT,
            "accessKeyId": "AKIA" + self.key_suffix(),
            "userName": self.name,
        }

    def key_suffix(self):
        # stable per persona
        h = abs(hash_str(self.name))
        return "".join(string.ascii_uppercase[(h >> (i * 3)) % 26] for i in range(16))


def hash_str(s):
    v = 5381
    for c in s:
        v = ((v << 5) + v + ord(c)) & 0xFFFFFFFF
    return v


PERSONAS = [
    Persona("ahmed", "user", "41.33.120.15", CLI, (9, 17),
            {"ListBuckets": 4, "GetObject": 10, "ListObjects": 5, "DescribeInstances": 5, "GetCallerIdentity": 1},
            sessions=(2, 4), per_session=(6, 25), weekend_prob=0.05),
    Persona("sara", "user", "197.45.88.20", CLI, (8, 18),
            {"PutObject": 8, "DescribeInstances": 8, "StartInstances": 2, "StopInstances": 2,
             "ListBuckets": 2, "GetObject": 3, "GetCallerIdentity": 1},
            sessions=(2, 3), per_session=(5, 18), weekend_prob=0.1),
    Persona("admin", "user", "41.33.120.10", CONSOLE, (10, 16),
            {"ListUsers": 6, "GetUser": 4, "ListPolicies": 3, "CreateUser": 1, "AttachUserPolicy": 1,
             "DescribeTrails": 2},
            sessions=(0, 1), per_session=(3, 10), weekend_prob=0.02, console=True),
    Persona("etl-role", "role", "3.80.12.45", BOTO, (0, 24),
            {"PutObject": 1}, hourly=True),
    Persona("auditor", "user", "41.33.120.30", CLI, (11, 12),
            {"DescribeTrails": 3, "GetTrailStatus": 3, "ListPolicies": 2, "ListUsers": 2},
            sessions=(0, 0), daily_at=(11, 0)),
]


def build_record(ts, persona, name, r, error=None):
    source, readonly, pf = EVENTS[name]
    rec = {
        "eventVersion": "1.09",
        "userIdentity": persona.identity(r),
        "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": REGION,
        "sourceIPAddress": persona.ip,
        "userAgent": persona.ua,
        "requestParameters": pf(r),
        "responseElements": None if readonly or error else {"requestId": str(uuid.UUID(int=r.getrandbits(128)))},
        "requestID": str(uuid.UUID(int=r.getrandbits(128))),
        "eventID": str(uuid.UUID(int=r.getrandbits(128))),
        "readOnly": readonly,
        "eventType": "AwsApiCall",
        "managementEvent": name not in ("GetObject", "PutObject"),
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management" if name not in ("GetObject", "PutObject") else "Data",
    }
    if error:
        rec["errorCode"] = error
        rec["errorMessage"] = {"AccessDenied": "User is not authorized to perform this operation",
                               "NoSuchKey": "The specified key does not exist."}.get(error, error)
    if persona.console:
        rec["tlsDetails"] = {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256",
                             "clientProvidedHostHeader": source}
    return rec


def pick(r, weights):
    names, w = zip(*weights.items())
    return r.choices(names, w)[0]


def day_events(day, persona):
    """Deterministic schedule for one persona on one local date (list of records, sorted)."""
    r = random.Random(f"{day.isoformat()}-{persona.name}")
    random.seed(r.random())   # for rid()/uuid helpers
    wd = day.weekday()
    start_day = datetime(day.year, day.month, day.day, tzinfo=TZ)
    times = []

    if persona.hourly:
        for h in range(0, 24, max(1, round(1 / SCALE))):
            t = start_day + timedelta(hours=h, minutes=r.randint(0, 2), seconds=r.randint(0, 59))
            times.append(t)
    elif persona.daily_at:
        if wd not in WEEKEND:
            t = start_day + timedelta(hours=persona.daily_at[0], minutes=r.randint(0, 25))
            times += [t + timedelta(seconds=r.randint(5, 40) * i) for i in range(max(2, round(r.randint(4, 7) * SCALE)))]
    else:
        if wd in WEEKEND and r.random() > persona.weekend_prob:
            return []
        lo, hi = persona.sessions
        if lo == hi == 0:
            return []
        for _ in range(r.randint(lo, hi) if wd not in WEEKEND else 1):
            h0, h1 = persona.hours
            # people cluster around morning start and just after lunch
            hour = r.choices(range(h0, h1), [3 if h in (h0, h0 + 1, 13, 14) else 1 for h in range(h0, h1)])[0]
            t = start_day + timedelta(hours=hour, minutes=r.randint(0, 59), seconds=r.randint(0, 59))
            n = r.randint(*persona.per_session)
            for _ in range(n):
                if r.random() < SCALE:
                    times.append(t)
                t += timedelta(seconds=r.expovariate(1 / 75) + 1)   # bursty gaps

    recs = []
    for t in sorted(times):
        name = pick(r, persona.weights)
        err = None
        if persona.kind != "role" and r.random() < ERROR_RATE:
            err = "AccessDenied" if name in ("StopInstances", "CreateUser", "AttachUserPolicy", "StartInstances") \
                else ("NoSuchKey" if name == "GetObject" else None)
        recs.append(build_record(t.astimezone(timezone.utc), persona, name, r, err))
    if persona.name == "admin" and recs and wd not in WEEKEND:
        pass
    # console logins precede console personas' sessions
    if persona.console and recs:
        first = datetime.strptime(recs[0]["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        login = build_record(first - timedelta(seconds=20), persona, "ConsoleLogin", r)
        login["responseElements"] = {"ConsoleLogin": "Success"}
        login["additionalEventData"] = {"MFAUsed": "Yes", "LoginTo": "https://console.aws.amazon.com/console/home"}
        recs.insert(0, login)
    return recs


def all_events_between(start_utc, end_utc):
    """All events with start_utc <= eventTime < end_utc."""
    out = []
    d0 = (start_utc.astimezone(TZ) - timedelta(days=1)).date()
    d1 = (end_utc.astimezone(TZ) + timedelta(days=1)).date()
    d = d0
    while d <= d1:
        for p in PERSONAS:
            for rec in day_events(d, p):
                t = datetime.strptime(rec["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if start_utc <= t < end_utc:
                    out.append(rec)
        d += timedelta(days=1)
    out.sort(key=lambda x: x["eventTime"])
    return out


# --- output ---------------------------------------------------------------------------
def key_for(ts_utc, stamp):
    return (f"AWSLogs/{ACCOUNT}/CloudTrail/{REGION}/{ts_utc:%Y/%m/%d}/"
            f"{ACCOUNT}_CloudTrail_{REGION}_{stamp:%Y%m%dT%H%MZ}_{uuid.uuid4().hex[:16].upper()}.json.gz")


def chunk_5min(records):
    """CloudTrail delivers a file roughly every 5 minutes; group by 5-minute window."""
    buckets = {}
    for rec in records:
        t = datetime.strptime(rec["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        w = t.replace(minute=t.minute - t.minute % 5, second=0)
        buckets.setdefault(w, []).append(rec)
    return buckets


def gz_bytes(records):
    raw = json.dumps({"Records": records}, separators=(",", ":")).encode()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as g:
        g.write(raw)
    return buf.getvalue()


class Sink:
    def __init__(self, out, s3):
        self.out, self.s3, self.client = out, s3, None
        self.count = self.files = 0
        if s3:
            import boto3
            from botocore.exceptions import ClientError
            self.client = boto3.client(
                "s3", endpoint_url=os.environ.get("AWS_ENDPOINT_URL", ENDPOINT), region_name=REGION,
                aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", "test"),
                aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY", "test"))
            try:
                self.client.head_bucket(Bucket=BUCKET)
            except ClientError:
                self.client.create_bucket(Bucket=BUCKET)
                print(f"created bucket {BUCKET}")

    def write(self, records):
        for window, recs in chunk_5min(records).items():
            data = gz_bytes(recs)
            key = key_for(window, window + timedelta(minutes=5))
            if self.out:
                path = os.path.join(self.out, key)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:
                    f.write(data)
            if self.client:
                self.client.put_object(Bucket=BUCKET, Key=key, Body=data)
            self.count += len(recs)
            self.files += 1


def main():
    global SCALE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["backfill", "live"])
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--out")
    ap.add_argument("--s3", action="store_true")
    ap.add_argument("--scale", type=float, default=SCALE, help="activity density 0.1-1.0 (default %(default)s)")
    ap.add_argument("--interval", type=int, default=300, help="live: seconds between uploads")
    a = ap.parse_args()
    if not a.out and not a.s3:
        ap.error("choose --out DIR and/or --s3")
    SCALE = max(0.05, min(1.0, a.scale))
    sink = Sink(a.out, a.s3)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    if a.mode == "backfill":
        recs = all_events_between(now - timedelta(days=a.days), now)
        sink.write(recs)
        print(f"backfill done: {sink.count} events in {sink.files} files")
        return

    print("Live mode: active hours 08:00-23:00 Cairo time (Ctrl+C to stop)")
    last = datetime.now(timezone.utc).replace(microsecond=0)
    rng = random.SystemRandom()   # separate from the seeded generator used for events
    while True:
        now_local = datetime.now(TZ)

        # Outside working hours: wait and do not generate backfill
        if now_local.hour < 8 or now_local.hour >= 23:
            print(f"{now_local:%Y-%m-%d %H:%M:%S} - Paused (outside working hours)")
            last = datetime.now(timezone.utc).replace(microsecond=0)
            time.sleep(60)
            continue

        # Random upload interval: 2 to 5 minutes
        interval = rng.randint(120, 300)
        time.sleep(interval)

        cur_local = datetime.now(TZ)

        # Recheck schedule after sleeping
        if cur_local.hour < 8 or cur_local.hour >= 23:
            last = datetime.now(timezone.utc).replace(microsecond=0)
            continue

        cur = datetime.now(timezone.utc).replace(microsecond=0)
        recs = all_events_between(last, cur)
        if recs:
            sink.write(recs)
        print(f"{cur_local:%H:%M:%S} +{len(recs)} events (total {sink.count})")
        last = cur


if __name__ == "__main__":
    main()
