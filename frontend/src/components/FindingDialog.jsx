import React from 'react'
import { ExternalLink, Ticket, X } from 'lucide-react'

const RISK_STYLES = {
  CLEAN: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  MALICIOUS: 'border-red-500/40 bg-red-500/15 text-red-300',
  SUSPICIOUS: 'border-yellow-500/40 bg-yellow-500/15 text-yellow-300',
  UNKNOWN: 'border-zinc-700 bg-zinc-800 text-zinc-300',
}

function formatTime(iso) {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return String(iso)
  return date.toLocaleString()
}

function parseReputation(raw) {
  if (!raw) return null
  if (typeof raw === 'object') return raw
  try {
    return JSON.parse(raw)
  } catch {
    return { raw: String(raw) }
  }
}

export default function FindingDialog({ finding, onClose }) {
  if (!finding) return null

  const reputation = parseReputation(finding.reputationDetail || finding.reputation)
  const preview = Array.isArray(finding.match_preview) ? finding.match_preview : []

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <button
        type="button"
        className="absolute inset-0 bg-black/70"
        aria-label="Close finding dialog"
        onClick={onClose}
      />
      <div className="relative z-10 flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-zinc-700 bg-zinc-950 shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-zinc-800 px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm font-bold text-zinc-100">{finding.indicator}</span>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                  RISK_STYLES[finding.risk] || RISK_STYLES.UNKNOWN
                }`}
              >
                {finding.risk || 'UNKNOWN'}
              </span>
            </div>
            <p className="mt-1 text-xs text-zinc-400">
              {finding.match_status} · {finding.indicator_type || 'ioc'} ·{' '}
              {formatTime(finding.created_at)}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 p-1.5 text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4 text-xs">
          <section>
            <h3 className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-500">
              Notes
            </h3>
            <p className="leading-relaxed text-zinc-300">{finding.notes || '—'}</p>
          </section>

          <section className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">
                SIEM matches
              </p>
              <p className="mt-1 font-mono text-sm text-zinc-100">{finding.match_count ?? 0}</p>
            </div>
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">Scan id</p>
              <p className="mt-1 truncate font-mono text-sm text-zinc-100">
                {finding.scan_id || '—'}
              </p>
            </div>
          </section>

          {(finding.zoho_ticket_id || finding.local_ticket_id) && (
            <section className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3">
              <h3 className="mb-2 flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-500">
                <Ticket className="h-3 w-3" />
                Tickets raised
              </h3>
              <div className="space-y-1 text-zinc-300">
                {finding.zoho_ticket_id && (
                  <p>
                    Zoho Desk:{' '}
                    <span className="font-mono text-zinc-100">{finding.zoho_ticket_id}</span>
                  </p>
                )}
                {finding.local_ticket_id && (
                  <p>
                    Local queue:{' '}
                    <span className="font-mono text-zinc-100">{finding.local_ticket_id}</span>
                  </p>
                )}
              </div>
            </section>
          )}

          {finding.sql_used && (
            <section>
              <h3 className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-500">
                SQL used
              </h3>
              <pre className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900 p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
                {finding.sql_used}
              </pre>
            </section>
          )}

          {preview.length > 0 && (
            <section>
              <h3 className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-500">
                Match preview
              </h3>
              <pre className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900 p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
                {JSON.stringify(preview, null, 2)}
              </pre>
            </section>
          )}

          {reputation && (
            <section>
              <h3 className="mb-1.5 flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-500">
                Reputation
                {reputation.permalink && (
                  <a
                    href={reputation.permalink}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-0.5 text-zinc-400 hover:text-zinc-200"
                  >
                    <ExternalLink className="h-3 w-3" />
                    VT
                  </a>
                )}
              </h3>
              <pre className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-900 p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
                {JSON.stringify(reputation, null, 2)}
              </pre>
            </section>
          )}
        </div>
      </div>
    </div>
  )
}
