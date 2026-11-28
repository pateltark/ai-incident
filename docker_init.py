"""
docker_init.py - one-shot bootstrap, run by the `init` service before the app starts.

  1. Postgres  : creates the database (if missing), the pgvector extension, tables  (seed_data.py)
  2. ClickHouse: creates the database + incident_copilot.application_logs

Safe to run on every `docker compose up` (everything is IF NOT EXISTS).
"""
import os
import sys

import clickhouse_connect

import seed_data  # reads DB_* from the environment


def init_postgres():
    seed_data.create_database_if_missing()
    seed_data.create_schema()


def init_clickhouse():
    db = os.getenv("CH_DATABASE", "incident_copilot")
    client = clickhouse_connect.get_client(
        host=os.getenv("CH_HOST", "clickhouse"),
        port=int(os.getenv("CH_PORT", "8123")),
        username=os.getenv("CH_USER", "default"),
        password=os.getenv("CH_PASSWORD", ""),
    )
    client.command(f"CREATE DATABASE IF NOT EXISTS {db}")
    client.command(f"""
        CREATE TABLE IF NOT EXISTS {db}.application_logs (
            id           Int64,
            service_id   Int32,
            service_name LowCardinality(String),
            level        LowCardinality(String),
            message      String,
            latency_ms   Nullable(Int32),
            request_id   String,
            timestamp    DateTime64(3, 'UTC')
        )
        ENGINE = MergeTree()
        ORDER BY (service_id, level, timestamp)
    """)
    print(f"[init] clickhouse: {db}.application_logs ready")


if __name__ == "__main__":
    try:
        init_postgres()
        init_clickhouse()
    except Exception as e:
        sys.exit(f"[init] failed: {e}")
    print("[init] done")