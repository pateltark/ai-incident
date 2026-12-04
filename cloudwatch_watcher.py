"""
cloudwatch_watcher.py
Continuously polls CloudWatch log group(s) and appends new events to app.log.

Run:   python cloudwatch_watcher.py
Stop:  Ctrl+C

.env:
    AWS_ACCESS_KEY_ID=...
    AWS_SECRET_ACCESS_KEY=...
    AWS_DEFAULT_REGION=ap-south-1

Choose WHAT to watch (first one that is set wins):
    CW_LOG_GROUPS=/aws/lambda/a,/ecs/b     # explicit comma-separated list
    CW_LOG_PREFIX=/aws/lambda              # every group starting with this prefix
    CW_LOG_PREFIX=                         # (empty/unset) -> ALL groups in the region
    CW_LOG_GROUP=/single/group             # old single-group setting still works

Optional:
    LOG_FILE=app.log
    POLL_SECONDS=5
    LOOKBACK_MINUTES=5
    CW_FILTER_PATTERN=ERROR
    REDISCOVER_SECONDS=60                  # how often to look for new log groups
"""
import os
import time
from collections import deque
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv

load_dotenv()

EXPLICIT = [g.strip() for g in os.getenv("CW_LOG_GROUPS", "").split(",") if g.strip()]
SINGLE = os.getenv("CW_LOG_GROUP", "").strip()
PREFIX = os.getenv("CW_LOG_PREFIX", "").strip()
LOG_FILE = os.getenv("LOG_FILE", "app.log")
POLL_SECONDS = int(os.getenv("POLL_SECONDS", "5"))
LOOKBACK_MINUTES = int(os.getenv("LOOKBACK_MINUTES", "5"))
FILTER_PATTERN = os.getenv("CW_FILTER_PATTERN", "")
REDISCOVER_SECONDS = int(os.getenv("REDISCOVER_SECONDS", "60"))
OVERLAP_MS = 30_000  # re-scan last 30s for late-ingested events (deduped by eventId)


def discover_groups(client):
    if EXPLICIT:
        return EXPLICIT
    if SINGLE and not PREFIX:
        return [SINGLE]
    kwargs = {"logGroupNamePrefix": PREFIX} if PREFIX else {}
    groups = []
    for page in client.get_paginator("describe_log_groups").paginate(**kwargs):
        groups += [g["logGroupName"] for g in page["logGroups"]]
    return groups


def fmt(group, event):
    ts = datetime.fromtimestamp(event["timestamp"] / 1000, tz=timezone.utc)
    msg = event["message"].rstrip("\n")
    return f"{ts.isoformat(timespec='milliseconds')} [{group}] [{event['logStreamName']}] {msg}\n"


def fetch(client, group, start_ms):
    kwargs = {"logGroupName": group, "startTime": start_ms}
    if FILTER_PATTERN:
        kwargs["filterPattern"] = FILTER_PATTERN
    while True:
        resp = client.filter_log_events(**kwargs)
        yield from resp.get("events", [])
        token = resp.get("nextToken")
        if not token:
            break
        kwargs["nextToken"] = token


def main():
    client = boto3.client("logs")
    start_default = int((time.time() - LOOKBACK_MINUTES * 60) * 1000)
    last_ts = {}                      # group -> last timestamp seen
    seen_ids, seen_order = set(), deque(maxlen=50_000)
    groups, last_discovery, backoff = [], 0, POLL_SECONDS

    with open(LOG_FILE, "a", encoding="utf-8") as out:
        print(f"Writing to {LOG_FILE}. Ctrl+C to stop.")
        while True:
            try:
                if time.time() - last_discovery > REDISCOVER_SECONDS:
                    found = discover_groups(client)
                    for g in found:
                        if g not in groups:
                            print(f"+ watching {g}")
                            # groups that appear later: start from now-lookback too
                            last_ts.setdefault(g, start_default)
                    groups, last_discovery = found, time.time()

                total = 0
                for g in groups:
                    try:
                        batch = sorted(fetch(client, g, max(last_ts[g] - OVERLAP_MS, 0)),
                                       key=lambda e: e["timestamp"])
                    except ClientError as e:   # one bad group must not stop the rest
                        code = e.response["Error"]["Code"]
                        if code in ("AccessDeniedException", "ResourceNotFoundException"):
                            print(f"skip {g}: {code}")
                            continue
                        raise
                    for ev in batch:
                        key = (g, ev["eventId"])
                        if key in seen_ids:
                            continue
                        if len(seen_order) == seen_order.maxlen:
                            seen_ids.discard(seen_order[0])
                        seen_order.append(key)
                        seen_ids.add(key)
                        out.write(fmt(g, ev))
                        last_ts[g] = max(last_ts[g], ev["timestamp"])
                        total += 1

                if total:
                    out.flush()
                    print(f"[{datetime.now():%H:%M:%S}] +{total} events from {len(groups)} groups")
                backoff = POLL_SECONDS
                time.sleep(POLL_SECONDS)

            except KeyboardInterrupt:
                print("\nStopped.")
                break
            except (ClientError, BotoCoreError) as e:
                print(f"AWS error: {e} (retrying in {backoff}s)")
                time.sleep(backoff)
                backoff = min(backoff * 2, 60)


if __name__ == "__main__":
    main()