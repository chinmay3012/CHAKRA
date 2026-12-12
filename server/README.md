# Chakra Server (Express / Node — MERN backend)

This is the **Express.js** API for Chakra (MongoDB + Express + React + Node).

The older FastAPI code remains under `../backend/` for reference. **Use this `server/` package for the Frigga MERN submission.**

## Quick start

```bash
cd server
cp .env.example .env   # or reuse keys from backend/.env
npm install
npm run dry-run        # offline credibility checks (no Gemini/VT/Zoho/OTX)
npm run dev            # http://127.0.0.1:8000
```

## DRY_RUN mode (default)

`DRY_RUN=true` in `.env`:

- **Never** calls Gemini, VirusTotal, OTX, Zoho, WHOIS, or ip-api when `DRY_RUN=true`
- Mongo collections: `alerts`, `iocs`, `triage_runs`, `findings`, `tickets`, `osint_reports`, `audit_logs`
- `POST /api/alerts/ingest-otx` — AlienVault → alerts + IOC extract
- Uses deterministic stubs for reputation / helpdesk / OSINT enrichment
- Still uses local SQLite SIEM + MongoDB for tickets

Set `DRY_RUN=false` only when you intentionally want live third-party APIs.

## Scripts

| Command | Purpose |
|---|---|
| `npm run dry-run` | Step checks: extractor → verdict → SIEM hunt → VT stub → Zoho stub → full pipeline |
| `npm run dev` | Watch mode Express API |
| `npm start` | Production-style start |

## API (same shapes as before)

- `GET /health`, `GET /api/health`
- `GET/POST/PATCH /api/tickets`, `DELETE /api/tickets/reset`
- `GET /api/siem/stats`, `POST /api/siem/seed`, `POST /api/siem/ingest`
- `GET /api/siem/findings`, `POST /api/siem/scan`
