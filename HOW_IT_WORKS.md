# Chakra — How The System Works (Simple Guide)

This document explains **what Chakra is**, **how data moves through it**, and **what every part of the UI means**.

Open the app at: **http://127.0.0.1:5173**  
Backend API at: **http://127.0.0.1:8000**

---

## 1. What is Chakra?

**Chakra** is an internal threat-hunt + triage system (Frigga-style).

In plain words:

1. Threat intel feeds (OTX / pasted intel / demo IOCs) give you indicators of compromise.
2. ScanX hunts those IOCs across company (or demo) SIEM logs.
3. **Only when an IOC is found in the logs** does Chakra ask VirusTotal if it is CLEAN / SUSPICIOUS / MALICIOUS.
4. If VirusTotal says **SUSPICIOUS** or **MALICIOUS**, Chakra opens a ticket (local queue + Zoho Desk).
5. Separately, analysts can still paste a one-off alert into the helpdesk UI for OSINT triage.

Think of it as: *world intel → hunt inside our logs → confirm with VT → ticket only when it’s real and bad.*

---

## 2. Big Picture (two paths)

```mermaid
flowchart TD
    subgraph hunt [Threat hunt — ScanX]
      A[Threat intel IOCs<br/>OTX / demo / pasted] --> B[SQL hunt in SIEM logs]
      B --> C{Found in logs?}
      C -->|MISS| D[Record finding only<br/>no VT · no ticket]
      C -->|HIT| E[VirusTotal<br/>rate-limited free tier]
      E --> F{Verdict}
      F -->|CLEAN / UNKNOWN| G[Record finding<br/>no ticket]
      F -->|SUS / MAL| H[Zoho Desk + local ticket]
    end

    subgraph desk [Manual helpdesk triage]
      I[Analyst pastes alert] --> J[Extract IOCs]
      J --> K[WHOIS / IP / OTX / score]
      K --> L[CLEAN / SUS / MAL ticket]
    end
```

---

## 3. ScanX Threat Pipeline (the Frigga idea)

This is the “hunt in our logs” path — **your mental model matches this**.

```mermaid
flowchart TD
    A[IOCs from threat intel] --> B[Gemini or rule-based SQL hunt]
    B --> C[ScanX runs SQL against SQLite SIEM]
    C --> D{IOC in company logs?}
    D -->|No MISS| E[Finding only<br/>save VT quota]
    D -->|Yes HIT| F[VirusTotal lookup]
    F --> G{VT verdict}
    G -->|CLEAN / UNKNOWN| H[Finding only]
    G -->|SUSPICIOUS / MALICIOUS| I[Raise ticket<br/>Local Chakra + Zoho Desk]
```

### VirusTotal free-tier guardrails

Your account is limited to **3 lookups/min**, **350/day**, **14k/month**, and must not be used for commercial workflows.

Chakra therefore:

| Cap | Default | Why |
|---|---|---|
| `VT_MAX_PER_MINUTE` | `3` | Matches free rate limit |
| `VT_MAX_PER_DAY` | `300` | Headroom under 350/day |
| `VT_MAX_PER_SCAN` | `3` | One demo scan won’t burn the day |

- VT is called **only for SIEM HITs** (not for misses).
- The quota module paces to ≤3/min and stops when the daily counter is full.
- If VT is skipped (cap), ScanX can fall back to free URLhaus for that hit, or record UNKNOWN.

**Why demo SQL SIEM?**  
You don’t have production Frigga logs wired yet, so Chakra uses a local SQLite “fake SIEM” with planted bad indicators mixed into normal traffic. Later you swap the SQL target for real Frigga/cloud log stores — the HIT → VT → Zoho logic stays the same.

---

## 4. What each UI section does

The screen is a **2-pane helpdesk console**.

```text
┌────────────────────────────────────────────────────────────┐
│ Top bar: brand, demo presets, ScanX, New Ticket, Reset     │
├──────────────────────┬─────────────────────────────────────┤
│ Left: Ticket Queue   │ Right: OSINT Dossier Drawer         │
│ (list of tickets)    │ (details of selected ticket)        │
└──────────────────────┴─────────────────────────────────────┘
```

### A) Top bar (command strip)

| What you see | What it is | Why it exists |
|---|---|---|
| **CHAKRA** title | Product brand | Shows you are in the triage console |
| **Live · 4s** | Auto-refresh indicator | UI polls backend every 4 seconds so SLA / new tickets appear live |
| **Phishing Domain Storm** | Demo button | Submits a phishing domain + IP ticket (deterministic OSINT path) |
| **Suspicious Login IP** | Demo button | Submits datacenter IP + spoofed email ticket |
| **CEO Impersonation** | Demo button | Submits vague text with no URL/IP (hypothesis path) |
| **ScanX SIEM** | Opens ScanX panel | Runs IOC hunting against demo SQL logs → VT on hits → Zoho if bad |
| **New Ticket** | Custom form | Lets you paste your own alert text |
| **Reset** | Demo cleanup | Clears Mongo `alerts` / `iocs` / `triage_runs` / `findings` / tickets (+ SQLite findings) |

---

### B) Left pane — Ticket Queue

This is your **inbox of security tickets**.

| UI element | Meaning | Why shown |
|---|---|---|
| Search box | Filter by ticket number, subject, domain, IP | Find one ticket quickly |
| Filters: ALL / MALICIOUS / SUSPICIOUS / CLEAN | Verdict filters | Focus only on dangerous items |
| Ticket card | One alert case | Each card = one investigation |
| `CHK-1001` | Ticket number | Human-readable ID |
| Priority badge (`Urgent` / `High` / …) | How fast an analyst should react | Comes from risk score |
| Verdict pill | Final machine verdict | Color meaning: **green = CLEAN**, **yellow = MALICIOUS**, **red = SUSPICIOUS** |
| `x2` / `x3` | Duplicate reports merged | Same indicator reported multiple times within 60 minutes |
| Primary indicator chip | Main IOC being investigated | Domain / IP / email / handle |
| Risk `75/100` | Numeric severity | Higher = worse |
| SLA countdown | Time left before auto-escalation | Only for unassigned MALICIOUS tickets |
| Tier-2 Escalated | SLA was missed | System escalated automatically |

**Click a ticket** → right pane loads its full dossier.

---

### C) Right pane — OSINT Dossier Drawer

This is the **investigation report** for the selected ticket.

#### 1. Action header
| Button | What it does | Why |
|---|---|---|
| **Assign to Me** | Sets an assignee | Stops SLA auto-escalation |
| **Re-Triage** | Runs investigation again | Useful after new intel / config changes |
| **Mark Resolved** | Closes the ticket | Ends the case |

#### 2. Verdict banner
| Field | Meaning |
|---|---|
| Verdict | CLEAN / SUSPICIOUS / MALICIOUS |
| Priority | Urgency for humans |
| Branch badge | `Deterministic OSINT` (had IOCs) or `LLM Hypothesis` (vague text) |
| Risk score bar | Visual 0–100 severity |
| Executive summary | Plain-language explanation of why it scored that way |

#### 3. Extracted Indicators (IOCs)
Shows what Chakra pulled from the ticket text:
- Domains
- IPs
- Emails
- Handles (`@name`)

**Why:** these are the “clues” used for lookups.

#### 4. Evidence cards
| Card | What it shows | Why it matters |
|---|---|---|
| **WHOIS & SSL (crt.sh)** | Registrar, age, young-domain flag, cert count | Brand-new domains are often phishing |
| **IP Geo & ASN** | Country, ISP, ASN, proxy/hosting flag | Datacenter/proxy IPs are higher risk |
| **Email MX / SPF / DMARC** | Mail auth records + disposable check | Missing auth often means spoofing |
| **Threat Intel (AlienVault OTX)** | Pulse count + tags | “Is this already known bad on the internet?” |

#### 5. Google Dorks / pivots
Clickable search links (Pastebin, GitHub, Telegram, crt.sh, etc.).

**Why:** one-click external hunting for analysts.

#### 6. Guardrail logs
Shows what Chakra blocked/sanitized (too-vague queries, unsafe syntax, clamps).

**Why:** proves the AI/search path didn’t run garbage queries.

#### 7. Audit timeline
Chronological events:
- `INGESTED`
- `DEDUPED`
- `OSINT_COMPLETE`
- `ASSIGNED`
- `SLA_ESCALATED`
- `RESOLVED`
- `GUARD_BLOCKED`

**Why:** full history of what the system did and when.

---

### D) New Ticket modal

Opened by **New Ticket**.

| Section | Purpose |
|---|---|
| 3 demo presets | Same as top-bar demos, for convenience |
| Subject / Description / Reporter email | Custom alert intake |
| `forceRetriage` checkbox | Bypass 60-minute dedup and force a new investigation |

---

### E) ScanX SIEM panel

Opened by **ScanX SIEM**.

| Section | What it shows | Why |
|---|---|---|
| SQL SIEM table counts | How many demo auth/dns/firewall/proxy logs exist | Confirms the fake SIEM is loaded |
| Reseed Demo Logs | Rebuilds planted malicious + normal logs | Reset hunt playground |
| Run Threat Scan | Full pipeline: SQL hunt → VT on hits → tickets if SUS/MAL | One-click Frigga-style demo |
| Last Scan Summary | Which IOCs HIT/MISS, VT quota used, tickets | Explains the hunt result |
| Findings list | Risk + match status + Zoho/local ticket links | Persistent hunt outcomes |
| Integration chips | OTX / Gemini / VirusTotal / Zoho on/off | Shows what is configured |

**Match status meanings**
- `HIT_BAD_REPUTATION` → found in logs **and** VT says SUS/MAL → **ticket raised**
- `HIT_CLEAN_OR_UNKNOWN` → found in logs but VT says clean / unknown / skipped → **no ticket**
- `MISS_NOT_IN_SIEM` → not in logs → **no VT, no ticket** (quota saved)

---

## 5. Verdict colors (UI legend)

| Color | Verdict | Meaning |
|---|---|---|
| Green | CLEAN | Looks safe / low risk |
| Yellow | MALICIOUS | High confidence bad, urgent |
| Red | SUSPICIOUS | Risky, needs human review |

---

## 6. Where data is stored

| Store | What it holds |
|---|---|
| **MongoDB** `alerts` | AlienVault OTX pulses, manual alerts, ScanX hunt alerts |
| **MongoDB** `iocs` | Normalized IOCs extracted from alerts (`alertIds` links) |
| **MongoDB** `triage_runs` | Each triage/ScanX run with **`iocIds` scanned** + per-IOC results |
| **MongoDB** `findings` | ScanX SIEM outcomes (dashboard source of truth, linked `iocId`) |
| **MongoDB** `tickets` / `osint_reports` / `audit_logs` | Analyst queue + dossiers |
| **SQLite SIEM** | Raw demo/ingested security **logs** only (SQL hunt target) |
| **`vt_quota.json`** | Daily / per-minute VirusTotal usage counters |
| **Zoho Desk** | Real helpdesk tickets only when SIEM hit + SUS/MAL |

Flow: **OTX/manual → `alerts` → extract → `iocs` → ScanX/triage → `triage_runs` (+ `findings` / `tickets`).**

---

## 7. Typical demo path (2 minutes)

1. Open `http://127.0.0.1:5173`
2. **ScanX SIEM → Ingest OTX Alerts** (writes Mongo `alerts` + `iocs`)
3. **Reseed → Run Threat Scan** (writes `triage_runs` + `findings`; SUS/MAL → tickets/Zoho)
4. Confirm Atlas collections `alerts`, `iocs`, `triage_runs`, `findings`, `tickets`
5. Optional: **New Ticket** for manual triage (also creates alert + iocs + triage_run)

---

## 8. One-sentence summary

**Chakra hunts threat-intel IOCs in your logs, confirms hits with VirusTotal under free-tier limits, and opens Zoho tickets only when something is both present and bad.**
