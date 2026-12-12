import React from 'react'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  ExternalLink,
  Flame,
  Globe,
  Loader2,
  Mail,
  Network,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  UserCheck,
} from 'lucide-react'

const VERDICT_BANNER = {
  CLEAN: 'border-emerald-500/35 bg-emerald-500/[0.06]',
  MALICIOUS: 'border-yellow-500/35 bg-yellow-500/[0.06]',
  SUSPICIOUS: 'border-red-500/35 bg-red-500/[0.06]',
  PENDING: 'border-zinc-800 bg-zinc-900',
}

const VERDICT_TEXT = {
  CLEAN: 'text-emerald-400',
  MALICIOUS: 'text-yellow-400',
  SUSPICIOUS: 'text-red-400',
  PENDING: 'text-zinc-300',
}

const SCORE_BAR = {
  CLEAN: 'bg-emerald-500',
  MALICIOUS: 'bg-yellow-400',
  SUSPICIOUS: 'bg-red-500',
  PENDING: 'bg-zinc-500',
}

function formatTime(iso) {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString()
}

function cleanErrorText(raw) {
  if (!raw) return ''
  const text = String(raw).trim()
  const lower = text.toLowerCase()
  if (lower.includes('whoisdomainnotfounderror') || lower.includes('no match for')) {
    return 'Domain not registered (no WHOIS record).'
  }
  const firstLine = text.split(/\r?\n/)[0].trim()
  const cutNotice = firstLine.split('>>>')[0].trim()
  const concise = cutNotice || firstLine
  return concise.length > 140 ? `${concise.slice(0, 137)}...` : concise
}

function renderInlineMarkdown(text) {
  // Parse **bold** and `code` cleanly without showing raw markdown symbols
  const tokens = []
  const regex = /(\*\*[^*]+\*\*|`[^`]+`)/g
  let lastIndex = 0
  let match
  let key = 0

  while ((match = regex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      tokens.push(text.slice(lastIndex, match.index))
    }
    const token = match[0]
    if (token.startsWith('**') && token.endsWith('**')) {
      tokens.push(
        <strong key={key++} className="font-semibold text-zinc-100">
          {token.slice(2, -2)}
        </strong>,
      )
    } else if (token.startsWith('`') && token.endsWith('`')) {
      tokens.push(
        <code
          key={key++}
          className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-200"
        >
          {token.slice(1, -1)}
        </code>,
      )
    }
    lastIndex = regex.lastIndex
  }

  if (lastIndex < text.length) {
    tokens.push(text.slice(lastIndex))
  }
  return tokens
}

function SummaryContent({ markdown }) {
  if (!markdown) return null
  const lines = markdown.split(/\r?\n/)
  const elements = []
  let bulletBuffer = []

  const flushBullets = (idxKey) => {
    if (bulletBuffer.length === 0) return
    elements.push(
      <ul key={`list-${idxKey}`} className="space-y-1.5 pl-4 text-xs text-zinc-300 list-disc">
        {bulletBuffer.map((item, i) => (
          <li key={i} className="leading-relaxed">
            {renderInlineMarkdown(item)}
          </li>
        ))}
      </ul>,
    )
    bulletBuffer = []
  }

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim()
    if (!line) {
      flushBullets(idx)
      return
    }
    if (line.startsWith('#### ')) {
      flushBullets(idx)
      elements.push(
        <h4
          key={`h4-${idx}`}
          className="pt-2 text-[11px] font-semibold uppercase tracking-wider text-zinc-400"
        >
          {line.slice(5)}
        </h4>,
      )
      return
    }
    if (line.startsWith('### ')) {
      flushBullets(idx)
      elements.push(
        <h3 key={`h3-${idx}`} className="text-sm font-semibold text-zinc-100">
          {line.slice(4)}
        </h3>,
      )
      return
    }
    if (line.startsWith('- ')) {
      bulletBuffer.push(line.slice(2))
      return
    }
    flushBullets(idx)
    elements.push(
      <p key={`p-${idx}`} className="text-xs leading-relaxed text-zinc-300">
        {renderInlineMarkdown(line)}
      </p>,
    )
  })
  flushBullets('end')

  return <div className="mt-4 space-y-2 rounded-lg border border-zinc-800 bg-zinc-950/90 p-4">{elements}</div>
}

function StatusPill({ value, trueLabel = 'Yes', falseLabel = 'No', invertDanger = false }) {
  if (value === null || value === undefined) {
    return <span className="rounded bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-400">Unknown</span>
  }
  const isSafe = invertDanger ? value : !value
  return (
    <span
      className={`rounded px-2 py-0.5 text-[11px] font-medium ${
        isSafe
          ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
          : 'bg-zinc-800 text-zinc-200 ring-1 ring-zinc-700'
      }`}
    >
      {value ? trueLabel : falseLabel}
    </span>
  )
}

export default function DossierDrawer({
  detail,
  loading,
  actionBusy,
  onAssign,
  onRetriage,
  onResolve,
}) {
  if (loading && !detail) {
    return (
      <section className="flex h-full items-center justify-center bg-zinc-950 text-xs text-zinc-400">
        <Loader2 className="mr-2 h-4 w-4 animate-spin text-zinc-400" />
        Loading OSINT Dossier...
      </section>
    )
  }

  if (!detail?.ticket) {
    return (
      <section className="flex h-full flex-col items-center justify-center bg-zinc-950 px-6 text-center">
        <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-zinc-800 bg-zinc-900 text-zinc-400">
          <Shield className="h-6 w-6" />
        </div>
        <h2 className="text-sm font-semibold text-zinc-200">Select a Ticket to Inspect Dossier</h2>
        <p className="mt-1 max-w-sm text-xs text-zinc-500">
          Chakra automatically extracts IOCs, runs parallel keyless OSINT lookups, applies
          guardrails, and builds an analyst-ready evidence dossier.
        </p>
      </section>
    )
  }

  const { ticket, osintReport, auditLogs = [] } = detail
  const indicators = osintReport?.extractedIndicators || {
    domains: [],
    ips: [],
    emails: [],
    handles: [],
  }
  const domainData = osintReport?.domainData
  const ipData = osintReport?.ipData
  const emailData = osintReport?.emailData
  const otxData = osintReport?.otxData
  const dorks = osintReport?.generatedDorks || []
  const guardrailLogs = osintReport?.guardrailLogs || []
  const isResolved = ticket.status === 'RESOLVED'
  const isEscalated = ticket.status === 'ESCALATED' || ticket.escalationTier > 1

  const domainErrors = (domainData?.errors || []).map(cleanErrorText).filter(Boolean)
  const emailErrors = (emailData?.errors || []).map(cleanErrorText).filter(Boolean)
  const ipError = cleanErrorText(ipData?.error)
  const otxError = cleanErrorText(otxData?.error)

  return (
    <section className="flex h-full flex-col bg-zinc-950">
      {/* Sticky Action Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900/70 px-6 py-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs font-semibold text-zinc-300">
              {ticket.ticketNumber}
            </span>
            <span className="rounded bg-zinc-800 px-2 py-0.5 text-[11px] font-medium text-zinc-300">
              {ticket.status}
            </span>
            {isEscalated && (
              <span className="inline-flex items-center gap-1 rounded bg-zinc-800 px-2 py-0.5 text-[11px] font-semibold text-zinc-200 ring-1 ring-zinc-700">
                <Flame className="h-3 w-3 text-yellow-400" />
                Tier-{ticket.escalationTier} Escalated
              </span>
            )}
            {ticket.occurrenceCount > 1 && (
              <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-[11px] font-semibold text-zinc-200 ring-1 ring-zinc-700">
                {ticket.occurrenceCount} Reports Merged
              </span>
            )}
          </div>
          <h2 className="mt-1 truncate text-base font-bold text-zinc-100">{ticket.subject}</h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            Reported by <span className="font-mono text-zinc-300">{ticket.reporterEmail}</span>
            {' · '}
            {formatTime(ticket.createdAt)}
            {ticket.assignee && (
              <>
                {' · '}Assigned to <span className="font-medium text-zinc-200">{ticket.assignee}</span>
              </>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={Boolean(actionBusy) || Boolean(ticket.assignee) || isResolved}
            onClick={() => onAssign(ticket._id)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-zinc-800 disabled:opacity-45"
          >
            <UserCheck className="h-3.5 w-3.5" />
            {ticket.assignee ? 'Assigned' : 'Assign to Me'}
          </button>

          <button
            type="button"
            disabled={Boolean(actionBusy)}
            onClick={() => onRetriage(ticket._id)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:bg-zinc-800 disabled:opacity-45"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${actionBusy === 'retriage' ? 'animate-spin' : ''}`} />
            Re-Triage
          </button>

          <button
            type="button"
            disabled={Boolean(actionBusy) || isResolved}
            onClick={() => onResolve(ticket._id)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-100 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-white disabled:opacity-45"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            {isResolved ? 'Resolved' : 'Mark Resolved'}
          </button>
        </div>
      </div>

      {/* Scrollable Dossier Body */}
      <div className="flex-1 space-y-5 overflow-y-auto p-6">
        {/* Verdict & Risk Score Banner */}
        <div
          className={`rounded-xl border p-4 ${
            VERDICT_BANNER[ticket.verdict] || VERDICT_BANNER.PENDING
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              {ticket.verdict === 'MALICIOUS' ? (
                <ShieldAlert className="h-7 w-7 text-yellow-400" />
              ) : ticket.verdict === 'SUSPICIOUS' ? (
                <AlertTriangle className="h-7 w-7 text-red-400" />
              ) : (
                <ShieldCheck className="h-7 w-7 text-emerald-400" />
              )}
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`text-lg font-extrabold tracking-tight ${
                      VERDICT_TEXT[ticket.verdict] || VERDICT_TEXT.PENDING
                    }`}
                  >
                    {ticket.verdict}
                  </span>
                  <span className="rounded bg-zinc-900 px-2 py-0.5 text-[11px] font-medium text-zinc-300 ring-1 ring-zinc-800">
                    Priority: {ticket.priority}
                  </span>
                  {osintReport?.branchUsed && (
                    <span className="inline-flex items-center gap-1 rounded bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300 ring-1 ring-zinc-800">
                      <Cpu className="h-3 w-3 text-zinc-400" />
                      {osintReport.branchUsed === 'LLM_HYPOTHESIS'
                        ? 'LLM Hypothesis'
                        : 'Deterministic OSINT'}
                    </span>
                  )}
                </div>
                <p className="mt-0.5 text-xs text-zinc-300">{ticket.description}</p>
              </div>
            </div>

            <div className="w-full min-w-[160px] sm:w-44">
              <div className="mb-1 flex items-baseline justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                  Risk Score
                </span>
                <span className="font-mono text-lg font-extrabold text-zinc-100">
                  {ticket.riskScore}
                  <span className="text-xs font-normal text-zinc-500">/100</span>
                </span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-zinc-900">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    SCORE_BAR[ticket.verdict] || SCORE_BAR.PENDING
                  }`}
                  style={{ width: `${Math.min(100, Math.max(0, ticket.riskScore || 0))}%` }}
                />
              </div>
            </div>
          </div>

          <SummaryContent markdown={osintReport?.summaryMarkdown} />
        </div>

        {/* Extracted Indicators */}
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
          <h3 className="mb-3 text-xs font-bold uppercase tracking-wider text-zinc-400">
            Extracted Indicators (IOCs)
          </h3>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[
              { label: 'Domains', items: indicators.domains },
              { label: 'IP Addresses', items: indicators.ips },
              { label: 'Emails', items: indicators.emails },
              { label: 'Handles', items: indicators.handles },
            ].map((group) => (
              <div key={group.label} className="rounded-lg border border-zinc-800 bg-zinc-950 p-2.5">
                <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                  {group.label} ({group.items?.length || 0})
                </div>
                {group.items?.length ? (
                  <div className="flex flex-wrap gap-1">
                    {group.items.map((val) => (
                      <span
                        key={val}
                        className="break-all rounded border border-zinc-700 bg-zinc-900 px-1.5 py-0.5 font-mono text-[11px] text-zinc-200"
                      >
                        {group.label === 'Handles' && !val.startsWith('@') ? `@${val}` : val}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="text-[11px] text-zinc-600">None detected</span>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Structured OSINT Evidence Cards */}
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {/* Domain / WHOIS & SSL Card */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="mb-3 flex items-center gap-2">
              <Globe className="h-4 w-4 text-zinc-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
                WHOIS & SSL (crt.sh)
              </h3>
            </div>
            {domainData ? (
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Domain</dt>
                  <dd className="truncate font-mono text-zinc-200">{domainData.domain}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Registrar</dt>
                  <dd className="truncate text-right text-zinc-200">
                    {domainData.registrar || 'Unavailable'}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Domain Age</dt>
                  <dd className="font-mono text-zinc-200">
                    {domainData.ageDays !== null && domainData.ageDays !== undefined
                      ? `${domainData.ageDays} days`
                      : 'Unknown'}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-zinc-500">Young (&lt;30d)</dt>
                  <dd>
                    <StatusPill value={domainData.youngDomain} trueLabel="Yes (<30d)" falseLabel="No" />
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">SSL Certs</dt>
                  <dd className="font-mono text-zinc-200">{domainData.sslCertCount ?? 'Unknown'}</dd>
                </div>
                {domainData.recentIssuers?.length > 0 && (
                  <div className="pt-1">
                    <dt className="mb-1 text-zinc-500">Recent Issuers</dt>
                    <dd className="flex flex-wrap gap-1">
                      {domainData.recentIssuers.slice(0, 4).map((issuer) => (
                        <span
                          key={issuer}
                          className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-300"
                        >
                          {issuer}
                        </span>
                      ))}
                    </dd>
                  </div>
                )}
                {domainErrors.length > 0 && (
                  <div className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-2 text-[11px] text-zinc-400">
                    {domainErrors.join(' · ')}
                  </div>
                )}
              </dl>
            ) : (
              <p className="text-xs text-zinc-500">No domain indicator evaluated for this ticket.</p>
            )}
          </div>

          {/* IP Geolocation & ASN Card */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="mb-3 flex items-center gap-2">
              <Network className="h-4 w-4 text-zinc-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
                IP Geo & ASN
              </h3>
            </div>
            {ipData ? (
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">IP Address</dt>
                  <dd className="font-mono text-zinc-200">{ipData.ip}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Country</dt>
                  <dd className="text-zinc-200">{ipData.country || 'Unknown'}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">ASN</dt>
                  <dd className="truncate text-right font-mono text-zinc-200">
                    {ipData.asn || 'Unknown'}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">ISP</dt>
                  <dd className="truncate text-right text-zinc-200">{ipData.isp || 'Unknown'}</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-zinc-500">Proxy / Hosting</dt>
                  <dd>
                    <StatusPill
                      value={ipData.isProxyOrHosting}
                      trueLabel="Flagged"
                      falseLabel="Clean"
                    />
                  </dd>
                </div>
                {ipError && (
                  <div className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-2 text-[11px] text-zinc-400">
                    {ipError}
                  </div>
                )}
              </dl>
            ) : (
              <p className="text-xs text-zinc-500">No IP indicator evaluated for this ticket.</p>
            )}
          </div>

          {/* Email MX / SPF / DMARC Card */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="mb-3 flex items-center gap-2">
              <Mail className="h-4 w-4 text-zinc-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
                Email MX / SPF / DMARC
              </h3>
            </div>
            {emailData ? (
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Domain</dt>
                  <dd className="truncate font-mono text-zinc-200">{emailData.domain}</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-zinc-500">MX Records</dt>
                  <dd>
                    <StatusPill
                      value={emailData.hasMx}
                      trueLabel={`Present (${emailData.mxRecords?.length || 0})`}
                      falseLabel="Missing"
                      invertDanger
                    />
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-zinc-500">SPF Policy</dt>
                  <dd>
                    <StatusPill
                      value={emailData.hasSpf}
                      trueLabel="Present"
                      falseLabel="Missing"
                      invertDanger
                    />
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-zinc-500">DMARC Policy</dt>
                  <dd>
                    <StatusPill
                      value={emailData.hasDmarc}
                      trueLabel="Present"
                      falseLabel="Missing"
                      invertDanger
                    />
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-zinc-500">Disposable</dt>
                  <dd>
                    <StatusPill
                      value={emailData.disposable}
                      trueLabel="Disposable"
                      falseLabel="Standard"
                    />
                  </dd>
                </div>
                {emailErrors.length > 0 && (
                  <div className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-2 text-[11px] text-zinc-400">
                    {emailErrors.join(' · ')}
                  </div>
                )}
              </dl>
            ) : (
              <p className="text-xs text-zinc-500">No email indicator evaluated for this ticket.</p>
            )}
          </div>

          {/* Threat Intel (AlienVault OTX) Card */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="mb-3 flex items-center gap-2">
              <Shield className="h-4 w-4 text-zinc-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
                Threat Intel (AlienVault OTX)
              </h3>
            </div>
            {otxData ? (
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Indicator</dt>
                  <dd className="truncate font-mono text-zinc-200">{otxData.indicator}</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-zinc-500">OTX Pulses</dt>
                  <dd>
                    <StatusPill
                      value={typeof otxData.pulseCount === 'number' ? otxData.pulseCount > 0 : null}
                      trueLabel={`${otxData.pulseCount} pulse(s)`}
                      falseLabel="0 pulses"
                    />
                  </dd>
                </div>
                {otxData.threatTags?.length > 0 && (
                  <div className="pt-1">
                    <dt className="mb-1 text-zinc-500">Threat Tags</dt>
                    <dd className="flex flex-wrap gap-1">
                      {otxData.threatTags.slice(0, 6).map((tag) => (
                        <span
                          key={tag}
                          className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-300"
                        >
                          {tag}
                        </span>
                      ))}
                    </dd>
                  </div>
                )}
                {otxData.pulses?.length > 0 && (
                  <div className="pt-1">
                    <dt className="mb-1 text-zinc-500">Top Pulses</dt>
                    <dd className="space-y-1 text-[11px] text-zinc-300">
                      {otxData.pulses.slice(0, 3).map((pulse) => (
                        <div key={pulse} className="truncate">
                          • {pulse}
                        </div>
                      ))}
                    </dd>
                  </div>
                )}
                {otxError && (
                  <div className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-2 text-[11px] text-zinc-400">
                    {otxError}
                  </div>
                )}
              </dl>
            ) : (
              <p className="text-xs text-zinc-500">
                Set <code className="font-mono text-zinc-400">OTX_API_KEY</code> in{' '}
                <code className="font-mono text-zinc-400">backend/.env</code> to enable AlienVault
                OTX threat-feed lookups.
              </p>
            )}
          </div>
        </div>

        {/* Clickable Google Dork & OSINT Pivot Links */}
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
          <h3 className="mb-3 text-xs font-bold uppercase tracking-wider text-zinc-400">
            OSINT Framework Pivots & Google Dorks ({dorks.length})
          </h3>
          {dorks.length > 0 ? (
            <div className="flex flex-wrap gap-2">
              {dorks.map((dork) => (
                <a
                  key={dork.url}
                  href={dork.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-zinc-500 hover:bg-zinc-900"
                >
                  <span>{dork.label}</span>
                  <ExternalLink className="h-3 w-3 text-zinc-400" />
                </a>
              ))}
            </div>
          ) : (
            <p className="text-xs text-zinc-500">No OSINT pivot links generated.</p>
          )}
        </div>

        {/* Guardrail Logs & Audit Timeline */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Guardrail Logs */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="mb-3 flex items-center gap-2">
              <Terminal className="h-4 w-4 text-zinc-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
                Guardrail Logs ({guardrailLogs.length})
              </h3>
            </div>
            {guardrailLogs.length > 0 ? (
              <ul className="space-y-1.5 font-mono text-[11px]">
                {guardrailLogs.map((entry, idx) => (
                  <li
                    key={`${idx}-${entry.slice(0, 24)}`}
                    className="rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 leading-snug text-zinc-300"
                  >
                    {entry}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-zinc-500">No guardrail events recorded.</p>
            )}
          </div>

          {/* Audit Timeline */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
            <div className="mb-3 flex items-center gap-2">
              <Activity className="h-4 w-4 text-zinc-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
                Audit Timeline ({auditLogs.length})
              </h3>
            </div>
            {auditLogs.length > 0 ? (
              <ol className="relative space-y-3 border-l border-zinc-800 pl-4">
                {auditLogs.map((event) => (
                  <li key={event._id || `${event.eventType}-${event.timestamp}`} className="relative">
                    <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full bg-zinc-500 ring-4 ring-zinc-900" />
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-bold text-zinc-200">
                        {event.eventType}
                      </span>
                      <span className="font-mono text-[10px] text-zinc-500">
                        {formatTime(event.timestamp)}
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-zinc-400">{event.message}</p>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-xs text-zinc-500">No audit events yet.</p>
            )}
          </div>
        </div>
      </div>
    </section>
  )
}
