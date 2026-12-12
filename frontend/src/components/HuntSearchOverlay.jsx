import React, { useEffect, useMemo, useState } from 'react'
import { Crosshair, Database, Loader2, Network, Radio, Shield } from 'lucide-react'

const LOG_SOURCES = [
  { id: 'auth_logs', label: 'Authentication / VPN', icon: Shield, hint: 'source_ip · user_name · dest_host' },
  { id: 'dns_logs', label: 'DNS resolver', icon: Radio, hint: 'query_name · response_ip' },
  { id: 'firewall_logs', label: 'Firewall / network', icon: Network, hint: 'source_ip · dest_ip · port' },
  { id: 'proxy_logs', label: 'HTTP proxy', icon: Database, hint: 'domain · url · user' },
]

const DEFAULT_IOCS = [
  '185.220.101.4',
  'secure-login-verify-auth.com',
  '45.33.32.156',
  'nonexistent-vendor-xyz.invalid',
  '203.0.113.50',
]

function parseIocs(text) {
  if (!text?.trim()) return DEFAULT_IOCS
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 3 && !s.startsWith('#'))
    .slice(0, 12)
}

/**
 * Full-panel hunting visualization while ScanX / OTX autopilot runs.
 * Cycles IOCs × SIEM log tables; parent unmounts when hunt completes.
 */
export default function HuntSearchOverlay({
  active,
  mode = 'scan',
  iocText = '',
  indicators = null,
}) {
  const iocs = useMemo(() => {
    if (Array.isArray(indicators) && indicators.length) {
      return indicators.map((i) => (typeof i === 'string' ? i : i.value || i.indicator)).filter(Boolean)
    }
    return parseIocs(iocText)
  }, [indicators, iocText])

  const [iocIndex, setIocIndex] = useState(0)
  const [logIndex, setLogIndex] = useState(0)
  const [tick, setTick] = useState(0)

  useEffect(() => {
    if (!active) return undefined
    setIocIndex(0)
    setLogIndex(0)
    setTick(0)
    const timer = setInterval(() => {
      setTick((t) => t + 1)
      setLogIndex((prev) => {
        const next = prev + 1
        if (next >= LOG_SOURCES.length) {
          setIocIndex((i) => (i + 1) % Math.max(iocs.length, 1))
          return 0
        }
        return next
      })
    }, 700)
    return () => clearInterval(timer)
  }, [active, iocs.length])

  if (!active) return null

  const currentIoc = iocs[iocIndex % iocs.length] || '…'
  const currentLog = LOG_SOURCES[logIndex]
  const LogIcon = currentLog.icon
  const title = mode === 'otx' ? 'OTX Autopilot · hunting SIEM' : 'ScanX · hunting SIEM logs'

  return (
    <div className="hunt-search-overlay absolute inset-0 z-20 flex items-center justify-center bg-zinc-950/90 p-6 backdrop-blur-md">
      <div className="hunt-search-card w-full max-w-lg rounded-2xl border border-zinc-700 bg-zinc-900 p-5 shadow-2xl">
        <div className="mb-4 flex items-center gap-2">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-emerald-300">
            <Crosshair className="h-4 w-4 hunt-radar" />
          </div>
          <div>
            <p className="text-sm font-semibold text-zinc-100">{title}</p>
            <p className="text-[11px] text-zinc-400">
              Querying company logs for threat-intel IOCs…
            </p>
          </div>
          <Loader2 className="ml-auto h-4 w-4 animate-spin text-zinc-400" />
        </div>

        <div className="mb-4 rounded-xl border border-zinc-800 bg-zinc-950 p-3">
          <p className="text-[10px] font-bold uppercase tracking-wider text-zinc-500">
            Searching for
          </p>
          <p className="mt-1 truncate font-mono text-sm font-semibold text-emerald-300 hunt-ioc-glow">
            {currentIoc}
          </p>
          <p className="mt-1 text-[11px] text-zinc-500">
            IOC { (iocIndex % iocs.length) + 1 } of {iocs.length}
          </p>
        </div>

        <div className="space-y-2">
          {LOG_SOURCES.map((src, idx) => {
            const Icon = src.icon
            const isActive = idx === logIndex
            const isDone = idx < logIndex
            return (
              <div
                key={src.id}
                className={`flex items-center gap-3 rounded-lg border px-3 py-2.5 transition ${
                  isActive
                    ? 'border-emerald-500/50 bg-emerald-500/10 hunt-log-active'
                    : isDone
                      ? 'border-zinc-800 bg-zinc-950/80 opacity-70'
                      : 'border-zinc-800/80 bg-zinc-950/40 opacity-45'
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isActive ? 'text-emerald-300' : 'text-zinc-500'
                  }`}
                />
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-semibold text-zinc-200">{src.label}</p>
                  <p className="truncate font-mono text-[10px] text-zinc-500">{src.id}</p>
                </div>
                {isActive ? (
                  <span className="inline-flex items-center gap-1 text-[10px] font-bold uppercase tracking-wide text-emerald-300">
                    <LogIcon className="h-3 w-3 animate-pulse" />
                    scanning
                  </span>
                ) : isDone ? (
                  <span className="text-[10px] font-medium text-zinc-500">checked</span>
                ) : (
                  <span className="text-[10px] text-zinc-600">queued</span>
                )}
              </div>
            )
          })}
        </div>

        <p className="mt-4 text-center text-[11px] text-zinc-500">
          <span className="font-mono text-zinc-400">{currentLog.hint}</span>
          {' · '}
          pass {Math.floor(tick / LOG_SOURCES.length) + 1}
        </p>
        <div className="hunt-scanline mt-3 h-1 overflow-hidden rounded-full bg-zinc-800">
          <div className="hunt-scanline-bar h-full rounded-full bg-emerald-400/80" />
        </div>
      </div>
    </div>
  )
}
