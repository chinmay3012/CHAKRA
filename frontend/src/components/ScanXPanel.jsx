import React, { useCallback, useEffect, useState } from 'react'
import {
  Database,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react'
import {
  getHealth,
  getSiemFindings,
  getSiemStats,
  ingestOtxAlerts,
  ingestSiemLogs,
  runSiemScan,
  seedSiem,
} from '../api/client.js'
import HuntSearchOverlay from './HuntSearchOverlay.jsx'

const RISK_STYLES = {
  CLEAN: 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30',
  MALICIOUS: 'text-red-300 bg-red-500/15 border-red-500/30',
  SUSPICIOUS: 'text-yellow-300 bg-yellow-500/15 border-yellow-500/30',
  UNKNOWN: 'text-zinc-300 bg-zinc-800 border-zinc-700',
}

const SAMPLE_INGEST = `{
  "replace": false,
  "auth_logs": [
    {
      "event_time": "2026-12-12T10:00:00Z",
      "user_name": "jdoe",
      "source_ip": "185.220.101.4",
      "dest_host": "vpn.frigga.local",
      "action": "login",
      "status": "failure"
    }
  ],
  "dns_logs": [
    {
      "event_time": "2026-12-12T10:01:00Z",
      "source_ip": "10.0.0.22",
      "query_name": "secure-login-verify-auth.com",
      "query_type": "A",
      "response_ip": "45.33.32.156",
      "action": "allow"
    }
  ]
}`

export default function ScanXPanel({ open, onClose, onTicketsChanged }) {
  const [stats, setStats] = useState(null)
  const [health, setHealth] = useState(null)
  const [findings, setFindings] = useState([])
  const [lastScan, setLastScan] = useState(null)
  const [iocText, setIocText] = useState('')
  const [ingestText, setIngestText] = useState('')
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState('')
  const [info, setInfo] = useState('')

  const refresh = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) {
      setBusy('refresh')
      setError('')
    }
    try {
      const [sRes, fRes, hRes] = await Promise.allSettled([
        getSiemStats(),
        getSiemFindings(40),
        getHealth(),
      ])
      const failures = []
      if (sRes.status === 'fulfilled') setStats(sRes.value)
      else failures.push(`stats: ${sRes.reason?.message || sRes.reason}`)
      if (fRes.status === 'fulfilled') setFindings(Array.isArray(fRes.value) ? fRes.value : [])
      else failures.push(`findings: ${fRes.reason?.message || fRes.reason}`)
      if (hRes.status === 'fulfilled') setHealth(hRes.value)
      else failures.push(`health: ${hRes.reason?.message || hRes.reason}`)

      if (failures.length === 3) {
        setError(`Failed to refresh: ${failures.join('; ')}`)
      } else {
        if (failures.length) setError(`Partial refresh — ${failures.join('; ')}`)
        else setError('')
        if (!quiet) {
          const counts = sRes.status === 'fulfilled' ? sRes.value?.counts : null
          const n = fRes.status === 'fulfilled' && Array.isArray(fRes.value) ? fRes.value.length : 0
          setInfo(
            counts
              ? `Refreshed · auth ${counts.auth_logs ?? 0} · dns ${counts.dns_logs ?? 0} · fw ${counts.firewall_logs ?? 0} · proxy ${counts.proxy_logs ?? 0} · findings ${n}`
              : `Refreshed · ${n} finding(s)`,
          )
        }
      }
    } catch (err) {
      setError(err?.message || 'Failed to load SQL SIEM state')
    } finally {
      if (!quiet) setBusy(null)
    }
  }, [])

  useEffect(() => {
    if (open) refresh({ quiet: true })
  }, [open, refresh])

  if (!open) return null

  const handleSeed = async () => {
    setBusy('seed')
    setInfo('')
    try {
      await seedSiem()
      setInfo('Demo SIEM logs reseeded (planted IOCs mixed into normal traffic).')
      await refresh({ quiet: true })
    } catch (err) {
      setError(err?.message || 'Seed failed')
    } finally {
      setBusy(null)
    }
  }

  const handleIngestOtx = async () => {
    setBusy('otx')
    setError('')
    setInfo('')
    try {
      const res = await ingestOtxAlerts(20)
      if (res.scan) setLastScan(res.scan)
      setInfo(
        res.message ||
          `OTX autopilot: +${res.ingest?.createdCount || 0} alert(s), ` +
            `${res.ingest?.indicators?.length || 0} IOC(s) hunted.`,
      )
      if (res.ingest?.otxError) setError(`OTX note: ${res.ingest.otxError}`)
      onTicketsChanged?.()
      await refresh({ quiet: true })
    } catch (err) {
      setError(err?.message || 'OTX autopilot failed')
    } finally {
      setBusy(null)
    }
  }

  const handleIngest = async () => {
    setBusy('ingest')
    setError('')
    setInfo('')
    try {
      const payload = JSON.parse(ingestText || SAMPLE_INGEST)
      const res = await ingestSiemLogs(payload)
      setInfo(`Ingested ${res.totalInserted} log row(s). ${res.message || ''}`)
      await refresh({ quiet: true })
    } catch (err) {
      setError(err?.message || 'Ingest failed — paste valid JSON with auth_logs / dns_logs / …')
    } finally {
      setBusy(null)
    }
  }

  const handleScan = async () => {
    setBusy('scan')
    setError('')
    setInfo('')
    try {
      const hasCustomIocs = Boolean(iocText.trim())
      const result = await runSiemScan({
        text: hasCustomIocs ? iocText : undefined,
        useOtx: true,
        // If user pasted IOCs against their own logs, don't auto-refill demo seed when empty
        ensureDemoLogs: !hasCustomIocs,
        createLocalTicket: true,
      })
      setLastScan(result)
      const tickets = result.ticketsCreated?.length ?? 0
      setInfo(
        `Scan done: ${result.scanx?.matchedCount ?? 0} SIEM hit(s), ${result.vtLookupsThisScan ?? 0} VT lookup(s), ${tickets} ticket(s).`,
      )
      await refresh({ quiet: true })
      if (onTicketsChanged) onTicketsChanged()
    } catch (err) {
      setError(err?.message || 'Scan failed')
    } finally {
      setBusy(null)
    }
  }

  const counts = stats?.counts || {}
  const truth = health?.truth || {}

  const hunting = busy === 'scan' || busy === 'otx'

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="relative flex max-h-[90vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900 shadow-2xl">
        <HuntSearchOverlay
          active={hunting}
          mode={busy === 'otx' ? 'otx' : 'scan'}
          iocText={iocText}
          indicators={lastScan?.indicators || null}
        />
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-zinc-800 text-zinc-200">
              <Database className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">ScanX · Threat Hunt Pipeline</h2>
              <p className="text-xs text-zinc-400">
                Intel IOCs → hunt logs → VirusTotal on hits → Zoho if SUS/MAL
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={hunting}
            className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 disabled:opacity-40"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-b border-zinc-800 px-5 py-3">
          <button
            type="button"
            disabled={Boolean(busy)}
            onClick={handleSeed}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50"
          >
            {busy === 'seed' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
            Reseed Demo Logs
          </button>
          <button
            type="button"
            disabled={Boolean(busy)}
            onClick={handleIngestOtx}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50"
            title="Autopilot: OTX ingest → extract IOCs → hunt SIEM → VT on hits → ticket if SUS/MAL"
          >
            {busy === 'otx' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldAlert className="h-3.5 w-3.5" />}
            OTX Autopilot
          </button>
          <button
            type="button"
            disabled={Boolean(busy)}
            onClick={handleIngest}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50"
          >
            {busy === 'ingest' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Database className="h-3.5 w-3.5" />}
            Ingest Logs JSON
          </button>
          <button
            type="button"
            disabled={Boolean(busy)}
            onClick={handleScan}
            className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-100 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-white disabled:opacity-50"
          >
            {busy === 'scan' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            Run Threat Scan
          </button>
          <button
            type="button"
            disabled={Boolean(busy)}
            onClick={() => refresh()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 disabled:opacity-50"
          >
            {busy === 'refresh' ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Refresh
          </button>
        </div>

        {error && (
          <div className="border-b border-red-500/40 bg-red-500/10 px-5 py-2 text-xs text-red-200">
            {error}
          </div>
        )}
        {info && !error && (
          <div className="border-b border-emerald-500/30 bg-emerald-500/10 px-5 py-2 text-xs text-emerald-100">
            {info}
          </div>
        )}

        <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto p-5 lg:grid-cols-2">
          <div className="space-y-4">
            <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-4">
              <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-zinc-400">
                What is real vs demo
              </h3>
              <ul className="space-y-1 text-[11px] text-zinc-400">
                <li>SIEM logs: <span className="text-zinc-200">{truth.siemLogs || '—'}</span></li>
                <li>Threat intel: <span className="text-zinc-200">{truth.threatIntel || '—'}</span></li>
                <li>Reputation: <span className="text-zinc-200">{truth.reputation || '—'}</span></li>
                <li>Helpdesk: <span className="text-zinc-200">{truth.helpdesk || '—'}</span></li>
                <li>Tickets DB: <span className="text-zinc-200">{truth.ticketsDb || '—'}</span></li>
              </ul>
              <p className="mt-2 text-[11px] text-zinc-500">{truth.siemNote}</p>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-4">
              <h3 className="mb-3 text-xs font-bold uppercase tracking-wider text-zinc-400">
                SQL SIEM Tables
              </h3>
              <div className="grid grid-cols-2 gap-2 text-xs">
                {['auth_logs', 'dns_logs', 'firewall_logs', 'proxy_logs', 'findings'].map((table) => (
                  <div key={table} className="rounded-lg border border-zinc-800 px-3 py-2">
                    <div className="font-mono text-[11px] text-zinc-400">{table}</div>
                    <div className="text-lg font-bold text-zinc-100">{counts[table] ?? '—'}</div>
                  </div>
                ))}
              </div>
              {(lastScan?.vtQuota || stats?.vtQuota) && (
                <p className="mt-3 text-[11px] text-zinc-500">
                  {(() => {
                    const q = lastScan?.vtQuota || stats?.vtQuota
                    return `VT quota: ${q.dailyCount}/${q.dailyLimit} today · ${q.minuteCount}/${q.minuteLimit}/min · max ${q.maxPerScan}/scan`
                  })()}
                </p>
              )}
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-4">
              <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-zinc-400">
                Hunt IOCs (optional)
              </h3>
              <p className="mb-2 text-[11px] text-zinc-500">
                Paste IPs/domains from threat intel. Empty = built-in demo IOC set.
              </p>
              <textarea
                value={iocText}
                onChange={(e) => setIocText(e.target.value)}
                rows={3}
                placeholder={'185.220.101.4\nbad-domain.example\n…'}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-200 outline-none focus:border-zinc-600"
              />
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-4">
              <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-zinc-400">
                Ingest real/exported logs (JSON)
              </h3>
              <textarea
                value={ingestText}
                onChange={(e) => setIngestText(e.target.value)}
                rows={6}
                placeholder={SAMPLE_INGEST}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 font-mono text-[10px] text-zinc-300 outline-none focus:border-zinc-600"
              />
            </div>

            {lastScan && (
              <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-4">
                <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-zinc-400">
                  Last Scan Summary
                </h3>
                <p className="text-xs text-zinc-300">
                  Scan ID <span className="font-mono text-zinc-200">{lastScan.scanId}</span>
                </p>
                <p className="mt-1 text-xs text-zinc-400">
                  Scanned {lastScan.scanx?.scanned ?? 0} IOCs · SIEM hits{' '}
                  {lastScan.scanx?.matchedCount ?? 0} · Misses{' '}
                  {lastScan.scanx?.unmatchedCount ?? 0} · VT lookups{' '}
                  {lastScan.vtLookupsThisScan ?? 0} · Tickets{' '}
                  {lastScan.ticketsCreated?.length ?? 0}
                </p>
                <div className="mt-3 max-h-56 space-y-2 overflow-y-auto">
                  {(lastScan.scanx?.results || []).map((row) => (
                    <div key={row.indicator} className="rounded-lg border border-zinc-800 p-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-zinc-200">{row.indicator}</span>
                        <span className="text-[11px] text-zinc-400">
                          {row.matched ? `HIT x${row.matchCount}` : 'MISS'}
                        </span>
                      </div>
                      {row.sql && (
                        <pre className="mt-1 max-h-20 overflow-auto whitespace-pre-wrap font-mono text-[10px] text-zinc-500">
                          {row.sql}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-4">
            <h3 className="mb-1 text-xs font-bold uppercase tracking-wider text-zinc-400">
              Findings ({findings.length})
            </h3>
            <p className="mb-3 text-[11px] text-zinc-500">
              Also mirrored on the main dashboard left panel — click a finding there for full detail.
            </p>
            {findings.length === 0 ? (
              <p className="text-xs text-zinc-500">No findings yet. Run a threat scan.</p>
            ) : (
              <ul className="max-h-[36rem] space-y-2 overflow-y-auto">
                {findings.map((f) => (
                  <li key={f.id} className="rounded-lg border border-zinc-800 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-zinc-100">{f.indicator}</span>
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-bold ${
                          RISK_STYLES[f.risk] || RISK_STYLES.UNKNOWN
                        }`}
                      >
                        {f.risk}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-zinc-400">
                      <span>{f.match_status}</span>
                      {f.local_ticket_id && <span>local ticket linked</span>}
                      {f.zoho_ticket_id && <span>Zoho: {f.zoho_ticket_id}</span>}
                    </div>
                    {f.notes && <p className="mt-1 text-[11px] text-zinc-500">{f.notes}</p>}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="border-t border-zinc-800 px-5 py-3 text-[11px] text-zinc-500">
          <ShieldAlert className="mr-1 inline h-3 w-3" />
          VirusTotal runs only on SIEM hits (free-tier capped). Tickets open only when VT says
          SUSPICIOUS/MALICIOUS. Misses are recorded without burning quota.
        </div>
      </div>
    </div>
  )
}
