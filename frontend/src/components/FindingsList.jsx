import React, { useMemo, useState } from 'react'
import {
  Crosshair,
  Inbox,
  Loader2,
  Search,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Ticket,
} from 'lucide-react'

const RISK_STYLES = {
  CLEAN: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  MALICIOUS: 'border-red-500/40 bg-red-500/15 text-red-300',
  SUSPICIOUS: 'border-yellow-500/40 bg-yellow-500/15 text-yellow-300',
  UNKNOWN: 'border-zinc-700 bg-zinc-800 text-zinc-300',
}

const RISK_FILTERS = ['ALL', 'MALICIOUS', 'SUSPICIOUS', 'CLEAN']

function RiskIcon({ risk }) {
  if (risk === 'MALICIOUS') return <ShieldAlert className="h-3 w-3" />
  if (risk === 'SUSPICIOUS') return <AlertTriangle className="h-3 w-3" />
  if (risk === 'CLEAN') return <ShieldCheck className="h-3 w-3" />
  return null
}

export default function FindingsList({
  findings = [],
  loading = false,
  onSelectFinding,
  onOpenScanX,
}) {
  const [riskFilter, setRiskFilter] = useState('ALL')
  const [query, setQuery] = useState('')

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (riskFilter !== 'ALL' && f.risk !== riskFilter) return false
      if (!query.trim()) return true
      const q = query.toLowerCase()
      return (
        String(f.indicator || '').toLowerCase().includes(q) ||
        String(f.match_status || '').toLowerCase().includes(q) ||
        String(f.zoho_ticket_id || '').toLowerCase().includes(q) ||
        String(f.notes || '').toLowerCase().includes(q)
      )
    })
  }, [findings, riskFilter, query])

  return (
    <aside className="flex h-full flex-col border-r border-zinc-800 bg-zinc-900/50">
      <div className="space-y-3 border-b border-zinc-800 p-3.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
            <Crosshair className="h-3.5 w-3.5 text-zinc-300" />
            ScanX findings
            <span className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 ring-1 ring-zinc-800">
              {findings.length}
            </span>
            {loading && <Loader2 className="h-3 w-3 animate-spin text-zinc-500" />}
          </div>
          <button
            type="button"
            onClick={onOpenScanX}
            className="text-[11px] font-medium text-zinc-400 underline-offset-2 hover:text-zinc-200 hover:underline"
          >
            Open ScanX
          </button>
        </div>

        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by IOC, status, Zoho id…"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {RISK_FILTERS.map((risk) => {
            const active = riskFilter === risk
            const count =
              risk === 'ALL' ? findings.length : findings.filter((f) => f.risk === risk).length
            return (
              <button
                key={risk}
                type="button"
                onClick={() => setRiskFilter(risk)}
                className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-semibold transition ${
                  active
                    ? 'bg-zinc-200 text-zinc-950'
                    : 'bg-zinc-950 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200'
                }`}
              >
                <span>{risk}</span>
                <span
                  className={`rounded px-1 text-[10px] ${
                    active ? 'bg-zinc-950/15 text-zinc-900' : 'bg-zinc-900 text-zinc-400'
                  }`}
                >
                  {count}
                </span>
              </button>
            )
          })}
        </div>
      </div>

      <div className="flex-1 space-y-2 overflow-y-auto p-3">
        {loading && findings.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 text-center text-xs text-zinc-500">
            Loading findings…
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 px-4 py-14 text-center">
            <Inbox className="mb-2 h-8 w-8 text-zinc-600" />
            <p className="text-xs font-medium text-zinc-300">No findings yet</p>
            <p className="mt-1 text-[11px] text-zinc-500">
              Run a threat scan from ScanX — results land here automatically.
            </p>
          </div>
        ) : (
          filtered.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => onSelectFinding?.(f)}
              className="group w-full rounded-xl border border-zinc-800 bg-zinc-950/80 p-3.5 text-left transition hover:border-zinc-600 hover:bg-zinc-900"
            >
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <span className="truncate font-mono text-[11px] font-semibold text-zinc-100">
                  {f.indicator}
                </span>
                <span
                  className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold tracking-wide ${
                    RISK_STYLES[f.risk] || RISK_STYLES.UNKNOWN
                  }`}
                >
                  <RiskIcon risk={f.risk} />
                  {f.risk || 'UNKNOWN'}
                </span>
              </div>
              <p className="truncate text-[11px] text-zinc-400">{f.match_status}</p>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-[10px] text-zinc-500">
                <span className="rounded bg-zinc-900 px-1.5 py-0.5 ring-1 ring-zinc-800">
                  {f.indicator_type || 'ioc'}
                </span>
                {f.match_count > 0 && <span>{f.match_count} SIEM hit(s)</span>}
                {f.zoho_ticket_id && (
                  <span className="inline-flex items-center gap-1 text-zinc-300">
                    <Ticket className="h-2.5 w-2.5" />
                    Zoho {f.zoho_ticket_id}
                  </span>
                )}
              </div>
            </button>
          ))
        )}
      </div>
    </aside>
  )
}
