# Chakra — Public Repo Security Checklist

Audit date: **2026-12-13**  
Target: https://github.com/chinmay3012/CHAKRA (fresh clone + local git history)

Legend: ✅ pass · ⚠️ residual risk · ❌ fail

---

## A. Secrets & credentials (clone-facing)

| # | Check | Result | Notes |
|---|---|---|---|
| A1 | No `.env` committed | ✅ | Only `server/.env.example` (empty values) |
| A2 | `.gitignore` covers `**/.env` | ✅ | Confirmed for `server/.env` and `backend/.env` |
| A3 | No secret values in git history | ✅ | Scanned Mongo password, Gemini, OTX, VT, Zoho client id/secret/refresh — **absent** from all commits |
| A4 | Fresh GitHub clone has no filled secrets | ✅ | Cloned to `/tmp`, rescanned — clean |
| A5 | No hardcoded API keys in `server/src` | ✅ | Keys read from `process.env` only |
| A6 | No Mongo URI with password in source/docs | ✅ | Default fallback is local `mongodb://localhost:27017` |
| A7 | Screenshots don’t contain secrets | ✅ | `docs/screenshots/*.png` string-scanned — no keys/URIs |
| A8 | README / HOW_IT_WORKS / STATUS have no live keys | ✅ | Placeholder / empty guidance only |
| A9 | Health/API responses don’t echo secrets | ✅ | `/api/health` returns booleans/quota counts, not key material |
| A10 | Untracked local `backend/` not on GitHub | ✅ | Not in remote; keep it that way |

---

## B. Accidental future leak risks

| # | Check | Result | Notes |
|---|---|---|---|
| B1 | Local `.env` still on disk | ⚠️ | **Expected** — never zip/share the whole folder with `.env` inside |
| B2 | Don’t `git add backend/` carelessly | ⚠️ | `.env` ignored, but prefer leaving Python tree out of public repo |
| B3 | Don’t paste keys into issues/PRs/README | ⚠️ | Process risk, not current code |
| B4 | Cursor/chat logs may contain past key paste | ⚠️ | Outside GitHub; don’t publish agent transcripts |

---

## C. App security (non-credential, demo scope)

| # | Check | Result | Notes |
|---|---|---|---|
| C1 | API auth / multi-tenant lock | ⚠️ | Local demo API is open by design (no login) — bind to localhost only |
| C2 | IOC → SQL string build | ⚠️ | Rule-based hunts interpolate indicators; OK for trusted demo input — don’t expose ScanX to the open internet without parameterization |
| C3 | DRY_RUN default for reviewers | ✅ | `.env.example` has `DRY_RUN=true` |
| C4 | Dependencies | ⚠️ | Run `npm audit` periodically in `server/` and `frontend/` |

---

## D. What a cloner **cannot** get from GitHub

- MongoDB Atlas password / URI with credentials  
- VirusTotal / OTX / Gemini / Zoho secrets  
- Your local SIEM DB contents (`server/data/` ignored)  
- Live Zoho tickets or Atlas data (needs their own `.env`)

## E. What a cloner **can** do

- Run the app with **their own** keys (or `DRY_RUN=true`)  
- See architecture, screenshots, empty `.env.example`  
- Call your **deployed** API only if you ever expose it publicly (you haven’t — local `127.0.0.1`)

---

## Verification commands (re-run anytime)

```bash
# 1) Ensure .env is ignored
git check-ignore -v server/.env

# 2) List any env-like tracked files (should only be .env.example)
git ls-files | grep -i env

# 3) Search history for a known secret fragment (should print nothing)
git grep -F 'YOUR_SECRET_FRAGMENT' $(git rev-list --all) || true

# 4) Fresh clone test
git clone https://github.com/chinmay3012/CHAKRA.git /tmp/chakra-check
rg -i 'mongodb\+srv://[^:]+:[^@]+@' /tmp/chakra-check || echo clean
```

---

## Verdict

**Public GitHub repo: no API keys or credentials are publicly viewable.**  
Secrets exist only in **local** ignored `.env` files. Residual risks are operational (don’t commit `backend/` blindly, don’t share zips with `.env`, don’t expose the API beyond localhost without auth).
