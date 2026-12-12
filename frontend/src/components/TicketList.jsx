import React, { useEffect, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Copy,
  Flame,
  Inbox,
  Loader2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Ticket,
  User,
} from 'lucide-react'

const VERDICT_STYLES = {
  CLEAN: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  MALICIOUS: 'border-red-500/40 bg-red-500/15 text-red-300',
  SUSPICIOUS: 'border-yellow-500/40 bg-yellow-500/15 text-yellow-300',
  PENDING: 'border-zinc-700 bg-zinc-800 text-zinc-300',
}

function formatCountdown(deadlineIso, nowMs) {
  if (!deadlineIso) return null
  const diffSec = Math.ceil((new Date(deadlineIso).getTime() - nowMs) / 1000)
  if (Number.isNaN(diffSec)) return null
  if (diffSec <= 0) return { label: 'SLA BREACHED', breached: true }
  if (diffSec >= 60) {
    const mins = Math.floor(diffSec / 60)
    const secs = diffSec % 60
    return { label: `SLA: ${mins}m ${secs}s`, breached: false }
  }
  return { label: `SLA: ${diffSec}s`, breached: false }
}

const ZOHO_RISK_STYLES = {
  CLEAN: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  MALICIOUS: 'border-red-500/40 bg-red-500/15 text-red-300',
  SUSPICIOUS: 'border-yellow-500/40 bg-yellow-500/15 text-yellow-300',
  UNKNOWN: 'border-zinc-700 bg-zinc-800 text-zinc-300',
}

export default function TicketList({
  tickets,
  selectedId,
  onSelect,
  verdictFilter,
  onVerdictFilterChange,
  searchQuery,
  onSearchQueryChange,
  loading,
  triaging = null,
  zohoFindings = [],
  onSelectZohoFinding,
}) {
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])

  const filtered = tickets.filter((ticket) => {
    if (verdictFilter !== 'ALL' && ticket.verdict !== verdictFilter) return false
    if (!searchQuery.trim()) return true
    const q = searchQuery.toLowerCase()
    return (
      (ticket.ticketNumber || '').toLowerCase().includes(q) ||
      (ticket.subject || '').toLowerCase().includes(q) ||
      (ticket.primaryIndicator || '').toLowerCase().includes(q) ||
      (ticket.reporterEmail || '').toLowerCase().includes(q)
    )
  })

  const zohoTickets = zohoFindings.filter((f) => {
    if (!f.zoho_ticket_id) return false
    if (verdictFilter !== 'ALL' && f.risk !== verdictFilter) return false
    if (!searchQuery.trim()) return true
    const q = searchQuery.toLowerCase()
    return (
      String(f.zoho_ticket_id).toLowerCase().includes(q) ||
      String(f.indicator || '').toLowerCase().includes(q) ||
      String(f.notes || '').toLowerCase().includes(q)
    )
  })

  return (
    <aside className="flex h-full flex-col border-zinc-800 bg-zinc-900/40">
      {/* Queue Controls */}
      <div className="space-y-3 border-b border-zinc-800 p-3.5">
        <div className="flex items-center justify-between gap-2">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
            Zoho / triage tickets
            <span className="ml-2 rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 ring-1 ring-zinc-800">
              {zohoFindings.filter((f) => f.zoho_ticket_id).length + tickets.length}
            </span>
          </div>
        </div>
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchQueryChange(e.target.value)}
            placeholder="Filter by CHK-#, domain, IP, subject..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder-zinc-500 focus:border-zinc-600 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {['ALL', 'MALICIOUS', 'SUSPICIOUS', 'CLEAN'].map((verdict) => {
            const active = verdictFilter === verdict
            const count =
              verdict === 'ALL'
                ? tickets.length
                : tickets.filter((t) => t.verdict === verdict).length
            return (
              <button
                key={verdict}
                type="button"
                onClick={() => onVerdictFilterChange(verdict)}
                className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-semibold transition ${
                  active
                    ? 'bg-zinc-200 text-zinc-950'
                    : 'bg-zinc-950 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200'
                }`}
              >
                <span>{verdict}</span>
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

      {/* Ticket Cards */}
      <div className="flex-1 space-y-2 overflow-y-auto p-3">
        {zohoTickets.length > 0 && (
          <div className="space-y-2">
            <p className="px-0.5 text-[10px] font-bold uppercase tracking-wider text-zinc-500">
              Zoho Desk ({zohoTickets.length})
            </p>
            {zohoTickets.map((f) => (
              <button
                key={`zoho-${f.id}-${f.zoho_ticket_id}`}
                type="button"
                onClick={() => onSelectZohoFinding?.(f)}
                className="group w-full rounded-xl border border-zinc-800 bg-zinc-950/80 p-3.5 text-left transition hover:border-zinc-600 hover:bg-zinc-900"
              >
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <Ticket className="h-3.5 w-3.5 text-zinc-400" />
                    <span className="font-mono text-[11px] font-semibold text-zinc-300">
                      Zoho {f.zoho_ticket_id}
                    </span>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                      ZOHO_RISK_STYLES[f.risk] || ZOHO_RISK_STYLES.UNKNOWN
                    }`}
                  >
                    {f.risk === 'MALICIOUS' && <ShieldAlert className="h-3 w-3" />}
                    {f.risk === 'SUSPICIOUS' && <AlertTriangle className="h-3 w-3" />}
                    {f.risk}
                  </span>
                </div>
                <p className="truncate font-mono text-xs font-semibold text-zinc-100">{f.indicator}</p>
                <p className="mt-1 truncate text-[11px] text-zinc-500">{f.match_status}</p>
              </button>
            ))}
          </div>
        )}

        {triaging && !triaging.ticketId && (
          <div className="triage-live-card w-full rounded-xl border p-3.5 text-left">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-[11px] font-semibold text-zinc-300">CHK-····</span>
                <span className="inline-flex items-center gap-1 rounded-full border border-yellow-500/40 bg-yellow-500/15 px-2 py-0.5 text-[10px] font-bold text-yellow-200">
                  <Loader2 className="h-3 w-3 animate-spin" />
                  TRIAGING
                </span>
              </div>
              <Sparkles className="h-3.5 w-3.5 text-emerald-300" />
            </div>
            <p className="line-clamp-2 text-xs font-semibold leading-snug text-zinc-50">
              {triaging.subject || 'Running OSINT triage…'}
            </p>
            <p className="mt-2 text-[11px] text-zinc-300">
              Extracting IOCs · scoring risk · writing dossier
            </p>
          </div>
        )}

        {loading && tickets.length === 0 && zohoTickets.length === 0 && !triaging ? (
          <div className="flex flex-col items-center justify-center py-16 text-center text-xs text-zinc-500">
            Loading triage queue...
          </div>
        ) : filtered.length === 0 && zohoTickets.length === 0 && !triaging ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 px-4 py-14 text-center">
            <Inbox className="mb-2 h-8 w-8 text-zinc-600" />
            <p className="text-xs font-medium text-zinc-300">No Zoho / triage tickets yet</p>
            <p className="mt-1 text-[11px] text-zinc-500">
              SUS/MAL ScanX hits open Zoho (and local) tickets here. You can also use New Ticket.
            </p>
          </div>
        ) : filtered.length === 0 ? null : (
          filtered.map((ticket) => {
            const isSelected = ticket._id === selectedId
            const isEscalated = ticket.status === 'ESCALATED' || ticket.escalationTier > 1
            const isResolved = ticket.status === 'RESOLVED'
            const isLiveTriage =
              triaging &&
              (triaging.ticketId === ticket._id ||
                (triaging.ticketNumber && triaging.ticketNumber === ticket.ticketNumber))
            const sla =
              !isResolved && !ticket.assignee && ticket.verdict === 'MALICIOUS'
                ? formatCountdown(ticket.slaDeadline, nowMs)
                : null

            return (
              <button
                key={ticket._id}
                type="button"
                onClick={() => onSelect(ticket._id)}
                className={`group w-full rounded-xl border p-3.5 text-left transition ${
                  isLiveTriage
                    ? 'triage-live-card'
                    : isSelected
                      ? 'border-zinc-500 bg-zinc-800/80'
                      : 'border-zinc-800 bg-zinc-950/80 hover:border-zinc-700 hover:bg-zinc-900'
                }`}
              >
                {/* Top row: ticket number, priority, dedup, verdict */}
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono text-[11px] font-semibold text-zinc-400">
                      {ticket.ticketNumber}
                    </span>
                    <span className="rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-zinc-300">
                      {ticket.priority}
                    </span>
                    {ticket.occurrenceCount > 1 && (
                      <span
                        title={`${ticket.occurrenceCount} duplicate reports merged`}
                        className="inline-flex items-center gap-0.5 rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] font-bold text-zinc-200 ring-1 ring-zinc-700"
                      >
                        <Copy className="h-2.5 w-2.5" />x{ticket.occurrenceCount}
                      </span>
                    )}
                  </div>

                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold tracking-wide ${
                      isLiveTriage
                        ? 'border-yellow-500/50 bg-yellow-500/20 text-yellow-200'
                        : VERDICT_STYLES[ticket.verdict] || VERDICT_STYLES.PENDING
                    }`}
                  >
                    {isLiveTriage ? (
                      <>
                        <Loader2 className="h-3 w-3 animate-spin" />
                        TRIAGING
                      </>
                    ) : (
                      <>
                        {ticket.verdict === 'MALICIOUS' && <ShieldAlert className="h-3 w-3" />}
                        {ticket.verdict === 'SUSPICIOUS' && <AlertTriangle className="h-3 w-3" />}
                        {ticket.verdict === 'CLEAN' && <ShieldCheck className="h-3 w-3" />}
                        {ticket.verdict}
                      </>
                    )}
                  </span>
                </div>

                {/* Subject */}
                <p className="line-clamp-2 text-xs font-semibold leading-snug text-zinc-100">
                  {ticket.subject}
                </p>

                {/* Primary Indicator + Risk Score */}
                <div className="mt-2 flex items-center justify-between gap-2">
                  <span className="max-w-[70%] truncate rounded bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300 ring-1 ring-zinc-800">
                    {ticket.primaryIndicator || 'unstructured-prose'}
                  </span>
                  <span className="font-mono text-[11px] font-semibold text-zinc-400">
                    Risk {ticket.riskScore}/100
                  </span>
                </div>

                {/* Footer: Escalation / SLA / Assignee / Status */}
                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-1.5 border-t border-zinc-800/80 pt-2 text-[11px]">
                  <div className="flex items-center gap-1.5">
                    {isResolved ? (
                      <span className="inline-flex items-center gap-1 font-medium text-emerald-400">
                        <CheckCircle2 className="h-3 w-3" />
                        Resolved
                      </span>
                    ) : isEscalated ? (
                      <span className="inline-flex items-center gap-1 rounded bg-red-500/15 px-1.5 py-0.5 font-semibold text-red-300">
                        <Flame className="h-3 w-3" />
                        Tier-2 Escalated
                      </span>
                    ) : ticket.assignee ? (
                      <span className="inline-flex items-center gap-1 text-zinc-300">
                        <User className="h-3 w-3" />
                        {ticket.assignee}
                      </span>
                    ) : (
                      <span className="text-zinc-500">Unassigned</span>
                    )}
                  </div>

                  {sla && (
                    <span
                      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                        sla.breached
                          ? 'bg-red-500/20 text-red-300 ring-1 ring-red-500/40'
                          : 'bg-zinc-900 text-zinc-300 ring-1 ring-zinc-700'
                      }`}
                    >
                      <Clock className="h-3 w-3" />
                      {sla.label}
                    </span>
                  )}
                </div>
              </button>
            )
          })
        )}
      </div>
    </aside>
  )
}
