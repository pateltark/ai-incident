# 🚨 AI Incident Copilot

### Plug-and-play incident detection & AI root-cause analysis for your AWS CloudWatch logs

*Point it at your own CloudWatch, run one `docker compose up`, and get incidents, similar past incidents and an AI-written investigation report - without touching your services.*

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](#-tech-stack)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)](#-quick-start)
[![AWS](https://img.shields.io/badge/AWS-CloudWatch-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)](#-connect-your-aws-cloudwatch)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](#-tech-stack)
[![LangGraph](https://img.shields.io/badge/LangGraph-Agent-1C3C3C?style=for-the-badge)](#-how-the-ai-agent-works)
[![ClickHouse](https://img.shields.io/badge/ClickHouse-Logs-FFCC01?style=for-the-badge&logo=clickhouse&logoColor=black)](#-tech-stack)
[![Postgres](https://img.shields.io/badge/Postgres-pgvector-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](#-tech-stack)

[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](#-license)
[![PRs](https://img.shields.io/badge/PRs-welcome-orange?style=flat-square)](#-contributing)

[**⚡ Quick Start**](#-quick-start) · [**☁️ Connect AWS**](#-connect-your-aws-cloudwatch) · [**🐳 Docker Commands**](#-docker-commands-cheat-sheet) · [**🏗 Architecture**](#-architecture) · [**🩺 Troubleshooting**](#-troubleshooting)

---

## 📌 Overview

**AI Incident Copilot** watches the logs your services already send to **AWS CloudWatch**, opens an incident when something is really wrong, and has an AI agent investigate it: what happened, the likely root cause, a suggested fix and how confident it is.

It is built around one idea: **it only ever *reads* from your CloudWatch.** You don't install anything on your servers, you don't give it write access, and it never touches your services.

**And you don't need the source code.** Everything ships as ready-made Docker images. You need Docker, one compose file and a `.env` file.

```
Your services ──▶ Your CloudWatch ──(read-only IAM user)──▶ AI Incident Copilot ──▶ Dashboard
   (your job)          (your job)                                (this project)
```

- **No duplicate alerts.** A new incident opens only for a genuinely new problem, or for the same problem after the previous incident was closed. Similar logs while an incident is open do not open another one.
- **It learns from your fixes.** When you resolve an incident you record the real root cause and fix. Future incidents are matched against those confirmed incidents and the agent uses them as hints.
- **The AI only suggests.** The AI report is stored separately from the root cause and resolution a human confirms.

> **Why it matters:** Reading logs at 3 a.m. is slow. This gives you a first-draft investigation, with evidence and similar past incidents, before you've opened a terminal.

---

## ✨ Key Features

|    | Feature                    | Description                                                                                          |
| -- | -------------------------- | ---------------------------------------------------------------------------------------------------- |
| ☁️ | **CloudWatch ingestion**   | Polls one, several or all log groups with a read-only IAM user. New log groups are picked up automatically |
| 🔎 | **Rule-based detection**   | Opens incidents for dependency failures, new error types and more (see the **Rules** page in the dashboard) |
| 🧬 | **Similar past incidents** | Each incident gets an embedding (`all-MiniLM-L6-v2`) and is matched against earlier resolved incidents with pgvector |
| 🤖 | **AI investigation**       | A LangGraph agent collects evidence, looks up similar incidents, and asks an LLM for a short, structured report |
| 🧾 | **Structured report**      | Symptoms · Root cause · Solution · Evidence · Confidence (HIGH / MEDIUM / LOW)                       |
| 🧑‍⚖️ | **Human in the loop**      | AI suggestions are kept apart from the root cause and fix that you confirm                           |
| 🛡 | **Token-safe LLM calls**   | A hard token budget keeps every request under the Groq free-tier limit (see [LLM token budget](#-llm-token-budget)) |
| 🐳 | **One-command setup**      | Databases, schema, backend, detector, log puller and dashboard all start from one `docker compose up` |
| 🧪 | **Demo mode**              | Try it with generated logs, no AWS account needed                                                    |

---

## 🏗 Architecture

```mermaid
flowchart LR
    subgraph YOURS["Your AWS account (you own this)"]
        SVC["Your services<br/>EC2 / ECS / Lambda / Docker"] --> CW[("CloudWatch Logs")]
    end

    subgraph COPILOT["AI Incident Copilot (docker compose)"]
        PULL["cloudwatch puller<br/>read-only IAM user"] --> FILE[("shared app.log volume")]
        FILE --> ING["Backend: ingest + parse<br/>FastAPI"]
        ING --> CH[("ClickHouse<br/>log storage")]
        ING --> RULES{"Detection rules"}
        RULES -- "new problem" --> PG[("Postgres + pgvector<br/>incidents + embeddings")]
        PG --> AGENT["LangGraph agent"]
        AGENT <--> LLM["Groq LLM"]
        AGENT --> PG
        PG --> UI["Web dashboard :8765"]
        CH --> UI
    end

    CW -. "read-only" .-> PULL
```

### Incident lifecycle

1. Your services write logs to **CloudWatch** (you set this up once, see [below](#-connect-your-aws-cloudwatch)).
2. The **`cloudwatch` service** polls your log groups and appends new events to a shared `app.log`.
3. The **backend** ingests `app.log`, parses each line and stores it in **ClickHouse**.
4. **Detection rules** run on the incoming logs. Each problem gets a *fingerprint*.
   - Same fingerprint already **open**, or opened very recently → **no new incident**.
   - New problem, or the same problem after the old incident was **closed** → **new incident**.
5. A new incident is stored in **Postgres** with an embedding, and the **AI agent** is called.
6. The agent returns a report that appears on the incident page.
7. You fix the problem, **resolve the incident** and record the real cause and fix. That becomes knowledge for the next, similar incident.

---

## 🤖 How the AI agent works

A small [LangGraph](https://github.com/langchain-ai/langgraph) pipeline runs once per new incident:

```
find_log  ──▶  find_similar  ──▶  summarize (LLM)  ──▶  save_report
   │                │                    │                   │
 collect          pgvector            Groq LLM            store the AI
 evidence         search of           writes the          report on the
 from logs        past, confirmed     report from         incident
 (ClickHouse)     incidents           the evidence
```

Rules the agent follows (from its system prompt):

- The evidence collected for **this** incident is the source of truth, and it must never invent logs, causes or fixes.
- Symptoms and root cause are kept separate. If the cause can't be established it says so.
- Past incidents are **hints, not evidence.** A past cause is used only if the current evidence supports it.
- `HIGH` confidence is never given on the strength of a past incident alone.

You can also re-run an investigation any time with the **Run investigation** button on the incident page.

### 🛡 LLM token budget

The free Groq tier allows **8,000 tokens per minute** for `openai/gpt-oss-20b`, counting the prompt *and* the reply. `llm_evidence.py` keeps every call inside that:

| Guard                 | What it does                                                                                     |
| --------------------- | ------------------------------------------------------------------------------------------------ |
| Evidence compaction   | Strips noisy prefixes, caps list sizes, removes empty/irrelevant sections, prints compact JSON   |
| Prompt budget         | The prompt is built to fit about 5,000 estimated tokens (system prompt + evidence + similar incidents) |
| Reply budget          | `max_completion_tokens = 2000`                                                                   |
| Per-minute limiter    | Tracks tokens used in the last 60 seconds and waits if the next call would cross the limit       |
| Auto-retry            | A `413` retries with a smaller prompt, a `429` waits the time Groq asks for                      |

Upgraded your Groq tier? Add `GROQ_TPM_LIMIT` (and optionally `LLM_PROMPT_BUDGET`) under `x-app → environment` in `docker-compose.yml` to use the extra room.

---

## 🛠 Tech Stack

| Layer                  | Technology                                          |
| ---------------------- | --------------------------------------------------- |
| **Language**           | Python 3.12                                         |
| **API / Backend**      | FastAPI + Uvicorn                                   |
| **Agent**              | LangGraph                                           |
| **LLM**                | Groq API - `openai/gpt-oss-20b`                     |
| **Embeddings**         | `sentence-transformers/all-MiniLM-L6-v2` (CPU, baked into the image) |
| **Incident store**     | PostgreSQL 16 + `pgvector`                          |
| **Log store**          | ClickHouse 24.8                                     |
| **Log mining**         | Drain3 (log template fingerprints)                  |
| **Log source**         | AWS CloudWatch Logs via `boto3`                     |
| **Packaging**          | Docker + Docker Compose, images on GitHub Container Registry (GHCR) |

---

## ⚡ Quick Start

> **You don't need to clone this repo, install Python or build anything.** You need **Docker**, **two small files** and a **`.env`**. The databases, schema, backend, AI agent and dashboard all come inside the images and set themselves up.

### Prerequisites

- **Docker Desktop** (Windows / macOS) or Docker Engine + the Compose plugin (Linux). Check with `docker compose version`.
- A free **Groq API key** → <https://console.groq.com/keys>
- *(For real logs)* an AWS account whose services already log to CloudWatch, plus a read-only IAM user ([how-to below](#-connect-your-aws-cloudwatch))
- About **4 GB of free RAM** for the stack

### 1. Make a folder and download the two files

```bash
mkdir ai-incident && cd ai-incident
```

**macOS / Linux**
```bash
curl -fsSLO https://raw.githubusercontent.com/pateltark/ai-incident/main/docker-compose.yml
curl -fsSL  https://raw.githubusercontent.com/pateltark/ai-incident/main/.env.example -o .env
```

**Windows PowerShell**
```powershell
Invoke-WebRequest https://raw.githubusercontent.com/pateltark/ai-incident/main/docker-compose.yml -OutFile docker-compose.yml
Invoke-WebRequest https://raw.githubusercontent.com/pateltark/ai-incident/main/.env.example -OutFile .env
```

(Or open the two files on GitHub, click **Copy raw file**, and save them as `docker-compose.yml` and `.env`.)

Your folder now contains just:

```
ai-incident/
├── docker-compose.yml
└── .env
```

### 2. Fill in `.env`

Open `.env` in any text editor and set the **three required values**:

| Variable        | What to put                                       |
| --------------- | ------------------------------------------------- |
| `GROQ_API_KEY`  | Your Groq key                                     |
| `DB_PASSWORD`   | Any password for the Postgres container           |
| `CH_PASSWORD`   | Any password for the ClickHouse container         |

Then choose where logs come from:

- **Your CloudWatch** → keep `COMPOSE_PROFILES=cloudwatch` and fill in the AWS section ([how to get these](#-connect-your-aws-cloudwatch)).
- **Just trying it out** → set `COMPOSE_PROFILES=demo`. Fake logs are generated, no AWS needed.

> ⚠️ Set the database passwords **before the first start.** The databases save them on first run. If you change them later, see [Troubleshooting](#-troubleshooting).

### 3. Download the images

```bash
docker compose pull
```

### 4. Start everything

```bash
docker compose up -d
```

The first start takes a minute or two: the databases get ready, a one-time `init` job creates the tables and then exits, and the backend waits for it before starting.

### 5. Open the dashboard

👉 **http://localhost:8765**  *(or your `FRONTEND_PORT`, see [Ports](#-ports))*

Check that everything is up:

```bash
docker compose ps
```

| Service      | Expected status                         |
| ------------ | --------------------------------------- |
| `postgres`   | `running (healthy)`                     |
| `clickhouse` | `running (healthy)`                     |
| `backend`    | `running (healthy)`                     |
| `watcher`    | `running`                               |
| `cloudwatch` | `running` *(cloudwatch profile)*        |
| `frontend`   | `running`, port `8765`                  |
| `init`       | not listed, because it's a one-shot job that exits when done (`docker compose ps -a` shows `Exited (0)`) |

Within a minute or two of logs flowing in, incidents appear on the **Incidents** page.

### Update to a newer version

```bash
docker compose pull
docker compose up -d
```
Your incidents and logs are kept (they live in Docker volumes).

### Stop or remove

```bash
docker compose stop        # pause, keep everything
docker compose down        # remove containers, keep your data
docker compose down -v     # remove containers AND all data (full reset)
```
---

## ☁️ Connect your AWS CloudWatch

You do two things in **your own** AWS account. The Copilot never changes anything there.

### Step A - Make sure your services send logs to CloudWatch

| Where your service runs                 | How logs get to CloudWatch                                                            |
| --------------------------------------- | ------------------------------------------------------------------------------------- |
| **Lambda**                              | Automatic (`/aws/lambda/<function>`)                                                  |
| **ECS (awslogs driver)**                | Automatic when the task definition uses the `awslogs` log driver                      |
| **Docker on EC2**                       | Use Docker's `awslogs` log driver (example below)                                     |
| **Log files on an EC2 / server**        | Install the **CloudWatch Agent** and list the files to ship                           |

Docker on EC2 example. Attach an IAM role to the instance with the `CloudWatchAgentServerPolicy` managed policy first:

```bash
docker run -d --name myapp \
  --log-driver=awslogs \
  --log-opt awslogs-region=ap-south-1 \
  --log-opt awslogs-group=/my-company/my-app \
  --log-opt awslogs-create-group=true \
  -e PYTHONUNBUFFERED=1 \
  your-image
```

> Your app must write to **stdout/stderr** for the `awslogs` driver to capture it. Containers must be **recreated** (not just restarted) to pick up a new log driver.

Confirm in the AWS console: **CloudWatch → Logs → Log groups**. Make sure the region selector matches your `AWS_DEFAULT_REGION`.

### Step B - Create a read-only IAM user

1. **IAM → Policies → Create policy → JSON**, name it `IncidentCopilotLogsReadOnly`:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": [
         "logs:DescribeLogGroups",
         "logs:DescribeLogStreams",
         "logs:FilterLogEvents",
         "logs:GetLogEvents",
         "logs:StartQuery",
         "logs:StopQuery",
         "logs:GetQueryResults"
       ],
       "Resource": "*"
     }]
   }
   ```
   Later you can limit `Resource` to specific log-group ARNs.

2. **IAM → Users → Create user** → name `incident-copilot-reader`, **no console access**, attach the policy above.
3. Open the user → **Security credentials → Create access key** → use case **Application running outside AWS** → copy the *Access key ID* and *Secret access key* (the secret is shown only once).

> Running the Copilot **on an EC2 instance**? Attach the same policy to the instance's IAM role instead and leave `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` empty. No keys to manage.

### Step C - Put it in `.env`

```env
COMPOSE_PROFILES=cloudwatch
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
AWS_DEFAULT_REGION=ap-south-1

# choose ONE way to select logs:
CW_LOG_GROUPS=/my-company/my-app,/ecs/payments   # specific groups
# CW_LOG_PREFIX=/ecs                             # every group starting with /ecs
# (leave both empty = every log group in the region)
```

Start (or restart) the stack, then watch the puller:

```bash
docker compose up -d
docker compose logs -f cloudwatch
```

You should see:

```
+ watching /my-company/my-app
[10:42:05] +12 events from 1 groups
```

---

## 🐳 Docker Commands Cheat Sheet

Run all of these from the project folder (where `docker-compose.yml` lives).

### Everyday

| Command | What it does | When to use it |
| ------- | ------------ | -------------- |
| `docker compose pull` | Downloads the latest prebuilt images from GHCR | Before first start and when you want updates |
| `docker compose up -d` | Creates and starts all services in the background | First start, or after changing `.env` (it recreates containers whose settings changed) |
| `docker compose ps` | Lists services and their health | Check that everything is running |
| `docker compose logs -f backend` | Streams one service's logs (`Ctrl+C` to stop) | Debugging. Replace `backend` with `cloudwatch`, `watcher`, `postgres`, `clickhouse`, `frontend` |
| `docker compose logs --tail 100` | Last 100 lines from every service | Quick overview |
| `docker compose stop` | Stops containers and **keeps** all data | Pause the stack |
| `docker compose start` | Starts stopped containers again | Resume |
| `docker compose restart backend` | Restarts one service | Rarely needed. It does **not** re-read `.env`, use `up -d` for that |
| `docker compose down` | Removes containers and network, **keeps** data volumes | Clean shutdown. Your incidents survive |
| `docker compose down -v` | Removes containers **and deletes all data** (`pgdata`, `chdata`, `logs`) | Full reset, for example after changing DB passwords |

### Profiles (choose the log source)

| Command | What it does |
| ------- | ------------ |
| `docker compose --profile cloudwatch up -d` | Also starts the CloudWatch puller (same as `COMPOSE_PROFILES=cloudwatch` in `.env`) |
| `docker compose --profile demo up -d` | Also starts the demo log generator (don't combine it with the `cloudwatch` profile) |

### Inside the containers

| Command | What it does |
| ------- | ------------ |
| `docker compose exec backend tail -n 20 /data/app.log` | Shows the last log lines the puller wrote, to confirm CloudWatch data is arriving |
| `docker compose exec backend python main.py <incident_id>` | Runs the AI investigation for one incident by hand and prints the report |
| `docker compose exec backend python resolve.py <incident_id>` | Resolves an incident from the terminal and records the confirmed root cause and fix |
| `docker compose exec postgres psql -U postgres -d ai_incident` | Opens a SQL shell on the incident database |

### What each service does

| Service | Image | Role |
| ------- | ----- | ---- |
| `postgres` | `pgvector/pgvector:pg16` | Stores incidents, services and embeddings |
| `clickhouse` | `clickhouse/clickhouse-server:24.8` | Stores the parsed log lines |
| `init` | backend image | One-shot job: creates all tables and extensions, then exits |
| `backend` | `ghcr.io/pateltark/ai-incident-backend` | FastAPI API, log ingest, detection and the AI agent |
| `watcher` | backend image | The rule detector console (`watch.py`) |
| `cloudwatch` | backend image | Pulls logs from **your** CloudWatch into the shared log file *(profile `cloudwatch`)* |
| `frontend` | `ghcr.io/pateltark/ai-incident-frontend` | The web dashboard, port **8765** on your machine (change with `FRONTEND_PORT`) |
| `simulator` | backend image | Generates demo logs *(profile `demo`)* |

Docker volumes: `pgdata` (Postgres), `chdata` (ClickHouse), `logs` (shared `app.log`).

---

## 🔌 Ports

**Only one port is opened on your machine: the dashboard.** Everything else (backend, Postgres, ClickHouse) talks over Docker's private network and is *not* published, so it can't clash with anything you already run, such as your own Postgres on `5432`.

| What | Default on your machine | Change it with | Inside Docker (don't change) |
| ---- | ----------------------- | -------------- | ---------------------------- |
| Dashboard | `8765` | `FRONTEND_PORT` in `.env` | `5173` |
| Backend API | not published | - | `8000` |
| Postgres | not published | `POSTGRES_PORT` (opt-in, see below) | `5432` |
| ClickHouse | not published | `CLICKHOUSE_PORT` (opt-in, see below) | `8123` |

### Change a port

1. Edit `.env`, for example `FRONTEND_PORT=9000`
2. Apply it: `docker compose up -d` (a plain `restart` does **not** re-read `.env`)
3. Open `http://localhost:9000`

A port mapping is written `HOST:CONTAINER`. Only the **host** number (the one on your machine) is configurable. The container number is fixed inside the image, which is why changing `FRONTEND_PORT` never needs any code change.

### Find out what is using a port

```powershell
# Windows PowerShell
netstat -ano | findstr :8765
netsh interface ipv4 show excludedportrange protocol=tcp   # ranges Windows has reserved (Hyper-V / WSL)
```
```bash
# macOS / Linux
lsof -i :8765
```
Pick a port that is free and **not** inside a Windows excluded range.

### Open the databases in a tool such as DBeaver (optional)

Not needed for normal use. If you want it, open `docker-compose.yml`, remove the `#` in front of the `ports:` line under `postgres` and/or `clickhouse`, then run `docker compose up -d`. They are bound to `127.0.0.1` only, with unusual defaults (`55432`, `58123`) so they don't collide with a database you already run. Change them with `POSTGRES_PORT` / `CLICKHOUSE_PORT` in `.env`.

---

## ⚙️ Configuration Reference

| Variable | Required | Default | Description |
| -------- | :------: | ------- | ----------- |
| `GROQ_API_KEY` | ✅ | - | Groq API key |
| `DB_PASSWORD` | ✅ | - | Postgres password |
| `CH_PASSWORD` | ✅ | - | ClickHouse password |
| `COMPOSE_PROFILES` | | - | `cloudwatch` or `demo` |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | for CloudWatch | empty | Read-only IAM user keys. Leave empty if an EC2 instance role is used |
| `AWS_DEFAULT_REGION` | for CloudWatch | - | Region of your log groups |
| `CW_LOG_GROUPS` | | empty | Comma-separated log groups to watch |
| `CW_LOG_PREFIX` | | empty | Watch every log group starting with this prefix. Both empty = all groups in the region |
| `CW_FILTER_PATTERN` | | empty | CloudWatch filter, e.g. `ERROR`. Empty = all lines |
| `POLL_SECONDS` | | `5` | How often CloudWatch is polled |
| `LOOKBACK_MINUTES` | | `5` | How far back the puller reads when it starts |
| `FRONTEND_PORT` | | `8765` | Port of the dashboard on your machine ([details](#-ports)) |
| `FRONTEND_BIND` | | `127.0.0.1` | `127.0.0.1` = reachable from this machine only, `0.0.0.0` = from other machines too |
| `POSTGRES_PORT`, `CLICKHOUSE_PORT` | | `55432`, `58123` | Only if you choose to publish the databases ([details](#-ports)) |
| `DB_NAME`, `DB_USER`, `CH_USER`, `CH_DATABASE` | | `ai_incident`, `postgres`, `default`, `incident_copilot` | Database names and users |
| `TAG` | | `latest` | Image tag to pull |

---

## 🔒 Security & Privacy

- **Read-only access.** The IAM policy only lists and reads logs. It cannot change or delete anything in your account.
- **Your keys stay on your machine.** They live in your local `.env` and are passed to the containers at runtime. They are never baked into an image, and `.env` is git-ignored.
- **What leaves your machine:** a *compacted excerpt* of the evidence for an incident (a few log lines, counts and similar-incident summaries) is sent to the **Groq API** to write the report. Don't log secrets, tokens or personal data. Avoid sending sensitive production data to an external LLM if your policy forbids it.
- **No login on the dashboard.** By default it only listens on `127.0.0.1` (this machine). If you set `FRONTEND_BIND=0.0.0.0` to reach it remotely, keep it on a private network or VPN, or put an authenticating reverse proxy in front of it. Don't expose it to the internet as-is.
- Rotate the IAM access key regularly, and delete it if it's ever pasted somewhere public.

---

## 🩺 Troubleshooting

| Problem | Likely cause and fix |
| ------- | -------------------- |
| `required variable CH_PASSWORD is missing a value` | `.env` is missing, in the wrong folder (it must sit next to `docker-compose.yml`), or the value is empty |
| `docker compose pull` fails (`unauthorized`, `not found`, `no matching manifest`) | You're offline, `TAG` in `.env` names a version that doesn't exist (remove it to use `latest`), or the images aren't published for your CPU type. Open an issue with the full error |
| `port is already allocated`, `address already in use` or `ports are not available ... forbidden by its access permissions` | The dashboard port is taken or reserved. Set another `FRONTEND_PORT` in `.env`, then `docker compose up -d`. See [Ports](#-ports) |
| Dashboard opens on this machine but not from another one | By default it listens on `127.0.0.1` only. Set `FRONTEND_BIND=0.0.0.0` (and protect it with a firewall or VPN) |
| No `cloudwatch` container | The profile isn't active. Set `COMPOSE_PROFILES=cloudwatch` in `.env` or use `--profile cloudwatch` |
| `AWS error: ... AccessDenied` | The IAM policy isn't attached to the user, or `Resource` doesn't cover your log group |
| `UnrecognizedClientException` / `InvalidClientTokenId` | Wrong access key or secret |
| `skip <group>: ResourceNotFoundException` | Wrong log-group name or wrong region |
| `cloudwatch` runs but the dashboard stays empty | Check `docker compose exec backend tail /data/app.log`. If it's empty, nothing is being pulled (check region and group names). If it has lines, wait a minute, because incidents open only when a rule matches |
| Incident has no AI report | `docker compose logs backend`. A Groq `429` means the per-minute limit, so wait a minute and press **Run investigation**. A `401` means a wrong `GROQ_API_KEY`, then fix `.env` and run `docker compose up -d` |
| Changed `.env` but nothing changed | `restart` doesn't re-read `.env`. Run `docker compose up -d` |
| Changed `DB_PASSWORD` / `CH_PASSWORD` after the first start and the services can't log in | The old password is stored in the volume. Run `docker compose down -v` to reset (**this deletes stored data**), then `up -d` |
| Duplicate lines after a restart | The puller re-reads the last `LOOKBACK_MINUTES` on start. Lower the value |

---

## 🧑‍💻 For Developers & Maintainers

*Users can skip this section.* You only need it to change the code or publish new images.

<details>
<summary><b>Build the images from source</b></summary>

```bash
git clone https://github.com/pateltark/ai-incident.git
cd ai-incident
cp .env.example .env                      # Windows: Copy-Item .env.example .env

docker compose -f docker-compose.yml -f docker-compose.build.yml build backend frontend
docker compose up -d
```

`docker-compose.build.yml` only adds the `build:` sections. The first build downloads CPU-only PyTorch and the embedding model (5 to 15 minutes). Keep `.dockerignore` in place so `venv/` and `.git` stay out of the build.

After changing any `.py` file, **rebuild**. `restart` and `up -d` don't pick up new code.

</details>

<details>
<summary><b>Publish new images to GHCR</b></summary>

```bash
# one-time: log in with a GitHub token that has the write:packages scope
echo $GITHUB_TOKEN | docker login ghcr.io -u pateltark --password-stdin

docker buildx build --platform linux/amd64,linux/arm64 \
  -t ghcr.io/pateltark/ai-incident-backend:latest --push .

docker buildx build --platform linux/amd64,linux/arm64 \
  -t ghcr.io/pateltark/ai-incident-frontend:latest --push ./frontend
```

Then on GitHub: **Profile → Packages →** each image **→ Package settings → Change visibility → Public**, otherwise users can't pull without logging in.

Tag releases too (for example `:1.0.0`), so users can pin a version with `TAG=1.0.0` in `.env`. Build for **both** `amd64` and `arm64`, or Apple Silicon Macs and ARM servers can't run the image.

</details>

<details>
<summary><b>Run each part without Docker</b></summary>

Only the databases run in Docker.

```bash
# 1. stop the app containers, keep the databases
docker compose stop backend watcher frontend cloudwatch

# 2. publish the DB ports locally: create docker-compose.override.yml
#    services:
#      postgres:   { ports: ["127.0.0.1:5433:5432"] }
#      clickhouse: { ports: ["127.0.0.1:8123:8123"] }
docker compose up -d postgres clickhouse

# 3. python env
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\Activate.ps1
pip install -r requirements.docker.txt
```

Set these in `.env` for local runs: `DB_HOST=localhost`, `DB_PORT=5433`, `CH_HOST=localhost`, `CH_PORT=8123`, `LOCAL_LOG_FILE=app.log`. Then run each piece by hand:

```bash
python docker_init.py                 # create tables
python test_llm_budget.py             # offline test of the token budget (no keys needed)
python cloudwatch_watcher.py          # pull CloudWatch logs into app.log
uvicorn api:app --port 8000           # backend: ingest + detection + API
python watch.py                       # rule detector console
python main.py <incident_id>          # run the AI agent for one incident
```

Delete `docker-compose.override.yml` before building or shipping.

</details>

<details>
<summary><b>Repository layout</b></summary>

```
.
├── api.py                    # FastAPI backend (starts log ingest, serves the dashboard API)
├── ingest.py                 # reads app.log -> parses -> ClickHouse
├── db.py                     # Postgres / ClickHouse access, rules' evidence queries, embeddings
├── watch.py                  # rule detector console
├── main.py                   # LangGraph AI agent (evidence -> similar incidents -> LLM -> save)
├── llm_evidence.py           # evidence compaction + hard token budget for LLM calls
├── cloudwatch_watcher.py     # read-only CloudWatch puller -> app.log
├── resolve.py                # resolve an incident and record the confirmed cause/fix
├── docker_init.py            # one-shot DB bootstrap (tables, pgvector extension)
├── generate_aws_simulator.py # demo log generator (profile: demo)
├── test_llm_budget.py        # offline tests for the token budget
├── frontend/                 # web dashboard
├── Dockerfile                # backend image (CPU PyTorch + baked embedding model)
├── docker-compose.yml        # the user-facing stack (pulls images)
├── docker-compose.build.yml  # developers: adds local build sections
├── requirements.docker.txt   # pinned Python dependencies for the image
├── .dockerignore
├── .env.example              # copy to .env
└── README.md
```

</details>
---

## 🗺 Roadmap

- [x] CloudWatch ingestion (one, many or all log groups)
- [x] Incident deduplication (new problem or re-opened after close)
- [x] Similar-incident search with pgvector
- [x] LangGraph investigation agent with structured reports
- [x] Hard token budget for Groq calls
- [x] One-command Docker Compose setup
- [ ] Redact secrets / personal data before logs go to the LLM
- [ ] Remember the CloudWatch read position across restarts (no re-read after a restart)
- [ ] Authentication for the dashboard
- [ ] Slack / email notifications when an incident opens
- [ ] Cross-account IAM role (instead of access keys)
- [ ] Optional local LLM (e.g. Ollama) so no log data leaves your network

---

## 🤝 Contributing

Contributions are welcome. Fork the repo, create a feature branch and open a pull request. Please run `python test_llm_budget.py` before submitting.

## 📄 License

Distributed under the MIT License. See `LICENSE` for details.

---

### 👨‍💻 Built by **Tark Patel**

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/<your-handle>)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/pateltark)

⭐ *If you found this useful, consider giving it a star!*
