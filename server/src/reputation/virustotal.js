import { config, isDryRun } from '../config.js'
import { acquireVtSlot, quotaStatus } from './vtQuota.js'

/** Known planted / demo IOCs for deterministic dry-run verdicts (no network). */
const DRY_RUN_VERDICTS = {
  '185.220.101.4': { verdict: 'MALICIOUS', malicious: 12, suspicious: 4, harmless: 47 },
  '45.33.32.156': { verdict: 'SUSPICIOUS', malicious: 1, suspicious: 3, harmless: 60 },
  'secure-login-verify-auth.com': { verdict: 'MALICIOUS', malicious: 8, suspicious: 2, harmless: 40 },
  'nonexistent-vendor-xyz.invalid': { verdict: 'SUSPICIOUS', malicious: 0, suspicious: 2, harmless: 10 },
}

export async function lookupReputation(indicator, indicatorType = 'auto', { allowLive = false } = {}) {
  const cleaned = String(indicator || '').trim().replace(/^\[|\]$/g, '')
  const base = {
    indicator: cleaned,
    indicatorType,
    provider: null,
    verdict: 'UNKNOWN',
    malicious: null,
    suspicious: null,
    harmless: null,
    undetected: null,
    score: null,
    error: null,
    skipped: false,
    quota: quotaStatus(),
  }

  if (!cleaned) {
    base.error = 'unsupported indicator'
    return base
  }

  // Prefer dry-run stubs — never hit VT/URLhaus unless explicitly allowed and not dry-run.
  if (isDryRun() || !allowLive) {
    const stub = DRY_RUN_VERDICTS[cleaned.toLowerCase()] || DRY_RUN_VERDICTS[cleaned]
    if (stub) {
      return {
        ...base,
        provider: 'dry_run_stub',
        verdict: stub.verdict,
        malicious: stub.malicious,
        suspicious: stub.suspicious,
        harmless: stub.harmless,
        undetected: 0,
        score: stub.malicious * 3 + stub.suspicious,
        error: null,
        skipped: false,
        quota: quotaStatus(),
      }
    }
    return {
      ...base,
      provider: 'dry_run_stub',
      verdict: 'CLEAN',
      malicious: 0,
      suspicious: 0,
      harmless: 1,
      undetected: 0,
      score: 0,
      error: null,
      skipped: false,
      quota: quotaStatus(),
    }
  }

  if (!config.virustotalApiKey) {
    base.skipped = true
    base.error = 'No VirusTotal key; live lookup disabled'
    return base
  }

  const slot = acquireVtSlot({ wait: false })
  if (!slot.allowed) {
    base.skipped = true
    base.error = slot.reason
    base.quota = quotaStatus()
    return base
  }

  // Live VT path (only when DRY_RUN=false and allowLive=true)
  try {
    let path
    const t = indicatorType.toLowerCase()
    if (t.includes('ip') || /^\d+\.\d+\.\d+\.\d+$/.test(cleaned)) {
      path = `/api/v3/ip_addresses/${encodeURIComponent(cleaned)}`
    } else {
      path = `/api/v3/domains/${encodeURIComponent(cleaned)}`
    }
    const res = await fetch(`https://www.virustotal.com${path}`, {
      headers: { 'x-apikey': config.virustotalApiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(12000),
    })
    if (!res.ok) {
      return { ...base, provider: 'virustotal', error: `VirusTotal HTTP ${res.status}`, quota: quotaStatus() }
    }
    const payload = await res.json()
    const stats = payload?.data?.attributes?.last_analysis_stats || {}
    const malicious = Number(stats.malicious || 0)
    const suspicious = Number(stats.suspicious || 0)
    const harmless = Number(stats.harmless || 0)
    const undetected = Number(stats.undetected || 0)
    const score = malicious * 3 + suspicious
    let verdict = 'CLEAN'
    if (malicious >= 3 || score >= 8) verdict = 'MALICIOUS'
    else if (malicious >= 1 || suspicious >= 2) verdict = 'SUSPICIOUS'
    return {
      ...base,
      provider: 'virustotal',
      verdict,
      malicious,
      suspicious,
      harmless,
      undetected,
      score,
      quota: quotaStatus(),
    }
  } catch (err) {
    return {
      ...base,
      provider: 'virustotal',
      error: `VirusTotal request failed (${err.name})`,
      quota: quotaStatus(),
    }
  }
}
