# Chakra

**Internal threat-hunt + security ticket triage**.

Chakra hunts threat-intel IOCs against SIEM logs, checks **SIEM hits** on VirusTotal (rate-limited), and create an alert on **Zoho Desk** tickets only when reputation is **SUSPICIOUS** or **MALICIOUS**. Analysts can also paste one-off alerts for OSINT triage.

> Internship submission for **Frigga Cloud — Software Developer Intern** (MERN stack).

---

## Features

- **ScanX SIEM hunt** — SQL hunt of IOCs in auth/DNS/firewall/proxy logs (demo SQLite or ingested exports)
- **Frigga pipeline** — `HIT → VirusTotal → Zoho` only if SUS/MAL; misses skip VT (saves free-tier quota)
- **Helpdesk triage** — ingest tickets, extract IOCs, score CLEAN / SUSPICIOUS / MALICIOUS
- **Dedup + SLA** — merge duplicate indicators; escalate unassigned MALICIOUS tickets
- **Integrations** — MongoDB Atlas, AlienVault OTX, VirusTotal, Zoho Desk (optional live; dry-run stubs available)
- **Health honesty** — `/api/health` labels what is real vs demo/stubbed

---

## Technologies

| Layer | Stack |
|---|---|
| Frontend | **React.js** (Vite) + Tailwind CSS |
| Backend | **Node.js** + **Express.js** (`server/`) |
| Database | **MongoDB** (Atlas) |
| SIEM store | SQLite (`better-sqlite3`) — stand-in for company logs |
| Optional APIs | VirusTotal, Zoho Desk, AlienVault OTX |

> MERN: **M**ongoDB · **E**xpress · **R**eact · **N**ode.  
> Legacy FastAPI code may remain under `backend/` for reference; **run `server/` for the submission.**

---

## Architecture

```text
Threat intel IOCs ──► ScanX (SQL SIEM) ──► HIT? ──► VirusTotal ──► SUS/MAL? ──► Zoho + local ticket
                           │                              │
                         MISS                          CLEAN
                           └── record only ───────────────┘

Manual alert ──► Express API ──► IOC extract + OSINT score ──► Mongo ticket queue (React UI)
```

```text
chakra/
├── frontend/          # React triage console + ScanX panel
├── server/            # Express API (primary MERN backend)
│   ├── src/
│   │   ├── index.js
│   │   ├── routes/    # tickets, siem, health
│   │   ├── siem/      # seed, scanx, pipeline, ingest
│   │   ├── triage/    # verdict + workflow
│   │   ├── reputation/# VirusTotal + quota
│   │   └── helpdesk/  # Zoho Desk
│   └── scripts/dry-run.js
├── HOW_IT_WORKS.md
└── docs/screenshots/
```

---

## Setup & installation

### Prerequisites

- Node.js 18+
- npm
- MongoDB Atlas URI (or local MongoDB)

### 1. Clone

```bash
git clone https://github.com/chinmay3012/CHAKRA.git
cd CHAKRA
```

### 2. Backend (`server/`)

```bash
cd server
cp .env.example .env
# Edit .env — set at least MONGO_URI and MONGO_DB_NAME=chakra
npm install
```

Useful `.env` flags:

| Variable | Meaning |
|---|---|
| `DRY_RUN=true` | **No** live Gemini / VT / OTX / Zoho calls (safe default for reviewers) |
| `DRY_RUN=false` | Enable live VT / Zoho / OTX when keys are set |
| `USE_GEMINI=false` | Keep Gemini off (rule-based hunts) |
| `VT_MAX_PER_MINUTE=3` | Free-tier VT pacing |
| `VT_MAX_PER_DAY=300` | Headroom under 350/day |

### 3. Frontend

```bash
cd ../frontend
npm install
```

Optional: `frontend/.env` with `VITE_API_BASE_URL=http://localhost:8000/api`

---

## How to run

**Terminal A — API**

```bash
cd server
npm run dry-run    # optional offline credibility check (no 3rd-party APIs)
npm run dev        # http://127.0.0.1:8000
```

**Terminal B — UI**

```bash
cd frontend
npm run dev        # http://127.0.0.1:5173
```

Open **http://127.0.0.1:5173** → **ScanX SIEM** → **Reseed Demo Logs** → **Run Threat Scan**.

With `DRY_RUN=true`, VT/Zoho are stubbed but the HIT/MISS/ticket path still runs.  
With `DRY_RUN=false` and keys filled, VT and Zoho are live (respect free-tier limits).

---

## Deploy on Render (live demo)

Repo includes [`render.yaml`](render.yaml) — **one Web Service** serves API + built React UI.

1. [MongoDB Atlas](https://cloud.mongodb.com) → Network Access → allow `0.0.0.0/0`
2. [Render](https://dashboard.render.com) → **New → Blueprint** → connect `chinmay3012/CHAKRA`
3. Set **`MONGO_URI`** (required). Leave `DRY_RUN=true` for a safe reviewer demo, or add VT/Zoho/OTX keys and set `DRY_RUN=false`
4. Deploy → open `https://<service>.onrender.com`  
   Health: `https://<service>.onrender.com/api/health`

Notes: free tier sleeps after idle (first load ~30–60s). SIEM SQLite is ephemeral and re-seeds on boot. Frontend is built with `VITE_API_BASE_URL=/api` (same origin).

---

## Screenshots / demonstration

### Dashboard — findings + Zoho tickets

![Chakra dashboard](docs/screenshots/CHAKRA_DASHBOARD.png)

Left: ScanX findings (filter by risk). Right: Zoho Desk + triage tickets (full width — no empty dossier placeholder).

### Finding detail dialog

![Finding detail (MISS / CLEAN)](docs/screenshots/Finding_Detail.png)

![Finding detail (HIT / MALICIOUS)](docs/screenshots/ScanX.png)

Click any finding for notes, SIEM matches, SQL used, reputation, and linked Zoho/local ticket ids.

### ScanX threat-hunt panel

![ScanX threat hunt](docs/screenshots/Manual_Triage.png)

Reseed / ingest / run hunt. VT only on SIEM hits; tickets only when reputation is SUS/MAL.

### Live VirusTotal + Zoho

![VirusTotal API quota](docs/screenshots/Virus_Total.png)

![Zoho Desk tickets from ScanX](docs/screenshots/Zoho_Desk_Ticket_Automation.png)

### Code0 map

![Code0 dependency graph](docs/screenshots/Code0_Map.png)

**Demo path (2 minutes)**

1. Start `server` + `frontend`
2. Open **ScanX SIEM** → Reseed → Run Threat Scan
3. Findings appear on the **left**; SUS/MAL open Zoho tickets on the **right**
4. Click a finding for its detail dialog; click a ticket for the full dossier

---

## AI development experience (Code0)

Frigga requires using the **[Code0 VS Code Extension](https://marketplace.visualstudio.com/items?itemName=frigga.code0)** during development. Below are **5 activities** where Code0 assisted; each was independently verified by running the app, APIs, or dry-run scripts.

### 1. Express API scaffold (MERN backend port)

- **Task:** Port ticket + SIEM routes from an early Python prototype to **Express/Node** so the stack matches MERN.
- **Code0 helped:** Route layout, Mongo client wiring, CORS, env config.
- **I verified:** `GET /health`, `GET /api/health`, ticket CRUD against Atlas.
- **Outcome:** Primary API lives in `server/` on port 8000.

### 2. ScanX SIEM hunt + SQLite schema

- **Task:** Demo SQL SIEM (auth/dns/firewall/proxy) with planted IOCs and guarded SELECT hunts.
- **Code0 helped:** Schema, seed data, rule-based SQL generator, ScanX runner.
- **I verified:** Seeded logs; `185.220.101.4` HITs; `203.0.113.50` MISSes.
- **Outcome:** Reliable hunt playground without a production SIEM.

### 3. Frigga pipeline (HIT → VT → Zoho)

- **Task:** Align product flow: VT **only on SIEM hits**; tickets **only if SUS/MAL**; free-tier caps.
- **Code0 helped:** Pipeline logic, VT quota module, Zoho OAuth ticket create (incl. contact object for 422).
- **I verified:** Live run — VT MALICIOUS (12/4); Zoho ticket created; miss path skipped VT.
- **Outcome:** Matches internal threat-hunt mental model; quota-safe.

### 4. React ScanX console UX

- **Task:** ScanX panel for seed/ingest/scan/refresh, custom IOC paste, real-vs-demo health chips.
- **Code0 helped:** Panel structure, API client calls, refresh feedback.
- **I verified:** UI against Express; removed confusing navbar demo presets.
- **Outcome:** Clearer Frigga-focused UI (ScanX / New Ticket / Reset).

### 5. Dry-run credibility script

- **Task:** Offline checks without burning Gemini/VT/Zoho.
- **Code0 helped:** `server/scripts/dry-run.js` step assertions.
- **I verified:** `npm run dry-run` → **6/6 passed**.
- **Outcome:** Safe regression path for reviewers and local testing.

---

## Where data is stored (Mongo-first)

```text
AlienVault OTX ──► alerts ──extract──► iocs
                                      │
Manual / ScanX ──► alerts ────────────┤
                                      ▼
                         triage_runs (iocIds scanned + per-IOC results)
                                      │
                         findings (ScanX SIEM outcomes, linked iocId)
                                      │
                         tickets / osint_reports / audit_logs (analyst queue)
```

| Collection | Purpose |
|---|---|
| `alerts` | Ingested AlienVault pulses, manual alerts, ScanX hunt alerts |
| `iocs` | Normalized indicators (`type` + `normalizedValue`), linked `alertIds` |
| `triage_runs` | Each triage/ScanX run with **`iocIds` scanned** + per-IOC results |
| `findings` | ScanX SIEM findings mirrored in Mongo (dashboard source of truth) |
| `tickets` | Helpdesk / SUS·MAL local queue (links `alertId`, `triageRunId`, `iocIds`) |
| `osint_reports` / `audit_logs` | Dossier detail + event trail |

SIEM **raw logs** stay in SQLite for SQL hunting; outcomes are written to Mongo.  
**OTX Autopilot** (ScanX panel) → `POST /api/alerts/ingest-otx` pulls OTX, extracts IOCs, and **immediately** runs ScanX against company logs (HIT→VT→ticket if SUS/MAL). Set `OTX_AUTOPILOT_MINUTES=15` on the server for background polling. **Reset** clears Mongo workspace collections + SQLite findings.

## Verified integrations

With `DRY_RUN=false` and keys set, the hunt path was probed end-to-end:

| Piece | Result |
|---|---|
| MongoDB Atlas | Connected |
| VirusTotal | `185.220.101.4` → MALICIOUS (live) |
| Zoho Desk | Tickets created for SUS/MAL SIEM hits |
| ScanX | HIT → VT → ticket; MISS → no VT / no ticket |
| Offline check | `cd server && npm run dry-run` → 6/6 |

Default reviewer mode: `DRY_RUN=true` (stubs VT/Zoho/OTX; pipeline still runs).

## Known limitations

- SQLite SIEM is a **stand-in** for production logs (ingest JSON via ScanX for exports)
- VirusTotal free tier: **3/min**, **300/day**, **3/scan** — VT only on SIEM hits
- Zoho requires Desk OAuth + org; without keys, local Chakra tickets still work
- Gemini is optional and off by default (`USE_GEMINI=false`)
- No live Frigga cloud log connector yet (JSON ingest instead)

---

## License

Built for Frigga Cloud internship evaluation — educational / assessment use.
