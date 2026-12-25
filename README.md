# NetSentry AI - Network Intrusion Detection and Traffic Analysis Platform

NetSentry AI analyses network traffic captured in PCAP/PCAPNG files (and, optionally, passively from an interface you are
authorised to monitor), computes traffic statistics, raises **explained security alerts**, and presents everything in a
dark SOC-style dashboard with alert management, analytics, PDF reports and an admin console.

> Analyse only networks and captures you own or are explicitly authorised to inspect.
> Detections are metadata-based and **can be false positives or false negatives**; they are not proof of an attack.

## Problem statement

Packet captures are large and hard to read. Analysts need a quick way to see what protocols and hosts dominate, spot
scans, floods and brute-force attempts, and understand *why* something was flagged, without sending traffic to a third party.

## Objectives

- Parse PCAP/PCAPNG safely (validation, size, packet and time limits) and summarise traffic
- Detect common attack patterns with transparent, documented rules
- Optionally add ML classification trained on public datasets (CIC-IDS2017 / UNSW-NB15), compared across four algorithms
- Manage alerts (severity, status), report to PDF, and enforce role-based access on the server

## Data sources are never mixed up

| Source | What it is | How it appears |
|---|---|---|
| **Uploaded PCAP** | Real captured traffic analysed offline | cyan "Uploaded PCAP" badge |
| **Live capture** | Passive capture on an authorised interface (opt-in, admin only) | green "Live capture" badge |
| **Simulated** | Synthetic traffic generated in memory to try the detectors (documentation IPs only; nothing is sent) | dashed amber "Simulated" badge, banner, PDF notice |
| **Rule-based vs ML** | Each alert records its method | "Rule-based" / "ML model" badge. With no trained model **nothing is ML** |

## Features

| Module | Included |
|---|---|
| Auth + RBAC | Register/login/logout, bcrypt, JWT, protected routes. Roles: **admin** (everything), **analyst** (upload, simulate, manage alerts), **viewer** (read-only) |
| PCAP analyzer | Drag-and-drop upload; extension + magic-byte + size validation; packet/time limits; protocol, size, top-talker and service stats; timeline; first 100 packets |
| Detection (10 rules) | Port scan (vertical + host sweep), brute-force connection rate, DDoS/DoS flood, volume spike, suspicious ports, beaconing, illegal TCP flags, ARP conflicts, oversized ICMP. Each alert carries its evidence |
| Firewall policy lab | Per-user synthetic packet simulator with priority-ordered allow/deny rules, default deny, TCP reply tracking, explainable burst/port-sweep signals, custom rules, and JSON export |
| ML | 25 flow features, dataset loader, preprocessing, training of Random Forest / Gradient Boosting / Decision Tree / Logistic Regression, hold-out evaluation, model comparison, joblib serialisation, inference |
| Alerts | Event ID, timestamp, source/destination IP, protocol, category, severity (Critical/High/Medium/Low), reason, status (New/Investigating/Resolved/False Positive); filters, search, detail drawer |
| Dashboard / analytics | Totals, normal/suspicious/attack packets, protocol distribution, traffic graph, attack and severity distribution, daily frequency, history |
| Reports | Per-analysis PDF and overall summary PDF |
| Admin | Users (role + enable/disable), platform stats, all analyses, all alerts, system logs |

## Architecture

```mermaid
flowchart LR
  B[React SPA] -- JWT --> API[FastAPI]
  API --> V[Upload validation: ext, magic bytes, size]
  V --> P[Scapy parser: headers only]
  L[Passive live capture - opt-in] --> R
  S[Simulator - synthetic] --> R
  P --> R[PacketRecords]
  R --> RULES[10 transparent rules]
  R --> F[Flow table] --> ML{Trained model?}
  ML -- yes --> MLD[ML flow classifier]
  RULES --> A[Alerts + stats]
  MLD --> A
  A --> DB[(SQLite / PostgreSQL)]
  DB --> API --> PDF[ReportLab PDFs]
```

```
NetSentry-AI/
├── backend/app/{api,core,database,models,schemas,services,network,detection,firewall,ml}
├── backend/tests/        pytest: API, auth, RBAC, PCAP parsing, flows, rules, ML pipeline, DB
├── frontend/src/{components,pages,layouts,services,hooks,context}   Vitest tests in src/__tests__
├── datasets/  trained_models/  reports/  docs/
```

## Technology stack

React 18, Vite, Tailwind CSS, React Router, Recharts, Lucide | FastAPI, SQLAlchemy 2, Pydantic v2, python-jose, bcrypt, ReportLab |
**Scapy** for packet parsing | scikit-learn, pandas, NumPy, joblib | SQLite (dev) or PostgreSQL | pytest, Vitest.

PyShark is not used: it needs the external `tshark` binary and is slower. Scapy covers everything required here.

## Installation

Requirements: Python 3.10+, Node.js 18+.

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                      # Windows: copy .env.example .env
#   set JWT_SECRET (python -c "import secrets; print(secrets.token_urlsafe(48))")
#   set ADMIN_EMAIL + ADMIN_PASSWORD to create an admin account at startup
uvicorn app.main:app --reload --port 8000                 # API docs: http://127.0.0.1:8000/docs (dev only)

# Frontend (second terminal)
cd frontend && npm install && npm run dev                 # http://localhost:5173
```

New registrations get the **analyst** role; promote or restrict users from the Admin panel.

**PostgreSQL (optional):** `docker compose -f docker-compose.postgres.yml up -d`, `pip install -r backend/requirements-postgres.txt`,
and set `DATABASE_URL=postgresql+psycopg2://netsentry:change-me-locally@localhost:5432/netsentry`. SQLite is used by default.
Not verified against a live PostgreSQL in this build (tests run on SQLite).

**Tests:** `cd backend && python -m pytest` and `cd frontend && npm test`.

### Authorised live capture (optional, off by default)

Only on networks you own or are authorised to monitor. It listens passively; nothing is transmitted.

1. In `backend/.env`: `LIVE_CAPTURE_ENABLED=true` and `LIVE_ALLOWED_INTERFACES=eth0` (your interface name).
2. Run the backend with capture privileges: Linux/macOS `sudo -E env "PATH=$PATH" uvicorn app.main:app --port 8000`
   (libpcap); Windows: install Npcap and start the terminal as Administrator.
3. Sign in as an **admin**, open *Network Monitor*, tick the authorisation box and start a capture (limited by `MAX_LIVE_SECONDS`).

Live capture could not be exercised on a real interface in the build environment; its logic (opt-in checks, allow-list,
privileges, passive `sniff` arguments, error handling) is covered by tests using a mocked `sniff`.

## Detection rules

Documented in-app (Intrusion Detection page) and in `backend/app/detection/rules.py`. Examples: a port scan fires when one
source probes >= 20 distinct ports on a host within 10 s; brute force when one source opens >= 15 connections to an
authentication port within 60 s; a flood when a destination receives >= 500 packets in one second. Severity scales with the
measured value. Thresholds are generic defaults in `DetectionConfig`, not tuned to your network.

**What "Normal / Suspicious / Attack traffic" means:** packets between hosts that a detection flagged count as suspicious
(suspicious-type categories) or attack (scan, flood, brute force, ML attack classes); everything else is "not flagged".
It is flow-level attribution, not a per-packet verdict, and "normal" does not mean verified safe.

## Firewall policy lab

The **Firewall Policy Lab** is a separate policy simulator alongside the intrusion-detection pipeline. Sign in as an analyst or admin, open **Firewall Policy Lab**, then inspect a packet or run the built-in scenario. Rules use first-match priority and default deny; allowed TCP replies can match a five-minute per-user flow table. The page shows the matched rule, decision reason, recent events, and transparent burst/port-sweep thresholds. It also supports custom rules and JSON export.

The lab evaluates synthetic packet metadata using documentation IP addresses. It does not capture live packets, forward traffic, or modify host firewall settings. Its rate and port-sweep signals are threshold heuristics, not a trained ML model. Policy, flows, and events are scoped per account in memory and reset when the backend process restarts. Read [the Bengali firewall lab guide](docs/FIREWALL_LAB_BN.md) and [the project report](reports/firewall_policy_lab.md) for the learning notes and showcase plan.

## Dataset and ML workflow

See [docs/DATASET.md](docs/DATASET.md). In short:

```bash
cd backend && python -m app.ml.train --dataset ../datasets/
```

Pipeline: load CSVs, normalise columns, map to the 25 flow features, map labels to NetSentry categories, stratified split,
train four algorithms, compare on the hold-out set (macro-F1 decides), save model + `model_meta.json`. At analysis time,
packets are grouped into bidirectional flows, features are computed with the same definitions, and non-Benign predictions are
aggregated into at most 50 ML alerts (never above High; scores are uncalibrated). **No model or metrics are included; none are invented.**
Features approximate CICFlowMeter's, so expect a gap between hold-out metrics and performance on your own traffic.

## API overview

All endpoints except register, login and health require `Authorization: Bearer <token>`. W = admin/analyst only; A = admin only.

| Method | Path | Description |
|---|---|---|
| POST | `/api/auth/register`, `/login`, `/logout` | Account lifecycle (rate-limited) |
| GET | `/api/auth/me` | Current user |
| POST (W) | `/api/analyses/pcap` | Upload PCAP/PCAPNG (multipart `file`) |
| POST (W) | `/api/analyses/simulate` | `{scenario: normal|port_scan|ddos|brute_force|mixed}` (labelled simulated) |
| GET | `/api/analyses`, `/api/analyses/{id}` | List (`source_type`, `skip`, `limit`) / details |
| DELETE (W) | `/api/analyses/{id}` | Delete analysis and its alerts |
| GET | `/api/analyses/{id}/report` | PDF report |
| GET | `/api/alerts` | Filters: `severity, status, category, source_type, method, analysis_id, search, sort, skip, limit` |
| GET / PATCH (W) | `/api/alerts/{id}` | Details / `{status}` |
| GET | `/api/dashboard/summary` | Totals and chart data (`source_type` filter) |
| GET | `/api/detection/overview` | Rule catalogue, engine status, model comparison |
| GET | `/api/firewall/state` | Current account's firewall lab rules, metrics, chart, and recent events |
| POST (W) | `/api/firewall/packets`, `/api/firewall/demo` | Inspect one synthetic packet or run the bundled firewall scenario |
| POST / DELETE (W) | `/api/firewall/rules`, `/api/firewall/rules/{rule_id}` | Add a custom rule / remove a custom rule |
| POST (W) | `/api/firewall/reset` | Reset the current account's in-memory firewall lab |
| GET | `/api/monitor/status` | Live-capture capability and simulation scenarios |
| POST (A) | `/api/monitor/capture` | Passive capture `{interface, duration_seconds, max_packets, authorized}` |
| GET | `/api/reports/summary` | Overall PDF |
| GET (A) | `/api/admin/stats`, `/users`, `/analyses`, `/alerts`, `/logs` | Platform views |
| PATCH (A) | `/api/admin/users/{id}/role`, `/active` | Manage users |
| GET | `/api/health` | Liveness + detection mode |

## Security notes

- Uploads: extension allow-list, magic-byte check, streamed size cap (`MAX_UPLOAD_MB`), sanitised names, private temp file, packet cap
  (`MAX_PACKETS`), wall-clock limit, concurrency limit; **the file is deleted after analysis and never executed**; payloads are never stored.
- Auth: bcrypt, JWT secret from the environment, role checks on the server for every protected route, per-IP rate limits (in memory).
- SQLAlchemy parameterised queries; search wildcards stripped; PDF text escaped; generic error messages; audit log without secrets.
- No scanning or probing of any network by the app; live capture is opt-in, admin-only, allow-listed and passive.
- Production caveats: token in `localStorage`, client-side logout (no revocation list), in-memory rate limits, Scapy dissects untrusted
  files (run the backend as an unprivileged user in a sandbox/container). Use HTTPS and a managed database.

## Screenshots

Not generated in this build. Run the app, save captures into `docs/screenshots/`, and link them here.

## Future improvements

DNS/TLS-aware rules, Zeek/Suricata log import, calibrated model scores and per-alert explanations, background job queue for large files,
streaming live dashboard, token revocation/refresh, Alembic migrations, persistent firewall policy history and rule shadowing analysis,
then a separate isolated-VM firewall enforcement adapter.

## License

MIT. See [LICENSE](LICENSE).
