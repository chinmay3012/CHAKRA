# Chakra — What Actually Works (Honest Status)

Last updated: **2026-12-13**.

## Stack shift (MERN)

| Layer | Now | Notes |
|---|---|---|
| Frontend | React (Vite) | Unchanged |
| API | **Express / Node** in `server/` | Primary for Frigga GOAL.md |
| DB | MongoDB Atlas | Unchanged |
| Old API | FastAPI in `backend/` | Kept for reference only |

Default: `server/.env` has **`DRY_RUN=true`** so Gemini / VT / OTX / Zoho are **not** called. Run `cd server && npm run dry-run` for offline checks (6/6).

## Verdict

**The Frigga hunt path works end-to-end on Express** (with dry-run stubs or live APIs when `DRY_RUN=false`). The main stand-in remains the **SQLite SIEM** (demo/ingested logs, not production Frigga).

### Live probe results

| Piece | Status | Evidence |
|---|---|---|
| MongoDB Atlas | **Real** | `ping` OK |
| AlienVault OTX | **Real** | `185.220.101.4` → 50 pulses |
| VirusTotal | **Real** | same IP → **MALICIOUS** (12 malicious / 4 suspicious) |
| Zoho Desk | **Real** | tickets created (e.g. `290321000000388163`) |
| ScanX SQL hunt | **Works** | HIT on planted/ingested logs |
| Full pipeline | **Works** | HIT → VT MALICIOUS → Zoho + local Chakra ticket; MISS → no VT |

Exact pipeline outcome from the probe:

- `185.220.101.4` → `HIT_BAD_REPUTATION` / MALICIOUS → Zoho + local ticket  
- `203.0.113.50` → `MISS_NOT_IN_SIEM` → no VT, no ticket  

## What still feels “demo” (and why)

| Piece | Reality |
|---|---|
| SQLite SIEM logs | Stand-in until Frigga production logs are wired. You can **ingest real exports** via ScanX → *Ingest Logs JSON* or `POST /api/siem/ingest`. |
| Top-bar demo tickets | Preset phishing/login/CEO scenarios for UI walkthroughs — optional. |
| Default IOC list | Used only when you don’t paste your own intel. Paste IOCs in ScanX to hunt custom indicators. |

## How to use it like the real product

1. Open **http://127.0.0.1:5173** → **ScanX SIEM**
2. Check **What is real vs demo** (from `/api/health`)
3. Either **Reseed Demo Logs** *or* paste exported Frigga-style logs as JSON and **Ingest**
4. Paste threat-intel IOCs (or leave empty for the built-in set)
5. **Run Threat Scan**
6. Confirm Zoho Desk for SUS/MAL hits only

## VirusTotal free tier

Configured caps: **3/min**, **300/day**, **3/scan**. VT is called **only on SIEM hits**.

## Frigga internship note (`GOAL.md`)

The assignment asks for **MERN** (Express/Node). This repo’s API is **FastAPI/Python**. Product idea + React + Mongo fit; backend stack does not match the letter of the brief until ported or waived.

## Known limits

- No live Frigga cloud log connector yet (ingest JSON instead)
- VT free tier is intentionally throttled
- Gemini is optional for SQL/hypothesis generation; rule-based fallbacks exist
