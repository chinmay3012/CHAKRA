import { config, isDryRun } from '../config.js'

const OTX_BASE = 'https://otx.alienvault.com/api/v1'

/** Dry-run sample pulses shaped like AlienVault OTX subscribed pulses. */
export function stubOtxPulses(limit = 10) {
  const now = new Date().toISOString()
  const samples = [
    {
      id: 'dry-pulse-tor-exit',
      name: '[DRY] Tor exit / honeypot activity',
      description: 'Observed traffic involving 185.220.101.4 in auth and firewall logs.',
      created: now,
      modified: now,
      tags: ['tor', 'honeypot', 'dry-run'],
      adversary: 'unknown',
      targeted_countries: [],
      indicators: [
        { type: 'IPv4', indicator: '185.220.101.4' },
        { type: 'domain', indicator: 'secure-login-verify-auth.com' },
      ],
    },
    {
      id: 'dry-pulse-phish-domain',
      name: '[DRY] Credential phishing domain',
      description: 'Phishing portal secure-login-verify-auth.com resolving to 45.33.32.156.',
      created: now,
      modified: now,
      tags: ['phishing', 'credential-theft', 'dry-run'],
      adversary: 'unknown',
      targeted_countries: ['US'],
      indicators: [
        { type: 'domain', indicator: 'secure-login-verify-auth.com' },
        { type: 'IPv4', indicator: '45.33.32.156' },
        { type: 'domain', indicator: 'nonexistent-vendor-xyz.invalid' },
      ],
    },
    {
      id: 'dry-pulse-benign-noise',
      name: '[DRY] Benign control indicators',
      description: 'Control set that should MISS or CLEAN in demo SIEM (203.0.113.50, 1.1.1.1).',
      created: now,
      modified: now,
      tags: ['control', 'dry-run'],
      adversary: null,
      targeted_countries: [],
      indicators: [
        { type: 'IPv4', indicator: '203.0.113.50' },
        { type: 'IPv4', indicator: '1.1.1.1' },
        { type: 'domain', indicator: 'google.com' },
      ],
    },
  ]
  return samples.slice(0, limit)
}

/**
 * Fetch subscribed AlienVault OTX pulses (or dry-run stubs).
 * @returns {Promise<{ pulses: object[], dryRun: boolean, error?: string }>}
 */
export async function fetchSubscribedPulses({ limit = 20 } = {}) {
  if (isDryRun() || !config.otxApiKey) {
    return {
      pulses: stubOtxPulses(limit),
      dryRun: true,
      error: isDryRun() ? null : 'OTX_API_KEY not configured — using stubs',
    }
  }

  try {
    const url = `${OTX_BASE}/pulses/subscribed?limit=${Math.min(50, Math.max(1, limit))}`
    const res = await fetch(url, {
      headers: {
        'X-OTX-API-KEY': config.otxApiKey,
        Accept: 'application/json',
      },
    })
    if (!res.ok) {
      const text = await res.text()
      return {
        pulses: stubOtxPulses(Math.min(limit, 3)),
        dryRun: false,
        error: `OTX HTTP ${res.status}: ${text.slice(0, 200)}`,
      }
    }
    const body = await res.json()
    const pulses = Array.isArray(body?.results) ? body.results : Array.isArray(body) ? body : []
    return { pulses: pulses.slice(0, limit), dryRun: false }
  } catch (err) {
    return {
      pulses: stubOtxPulses(Math.min(limit, 3)),
      dryRun: false,
      error: `${err.name}: ${err.message}`,
    }
  }
}

export async function lookupOtxIndicator(indicator, type = 'IPv4') {
  if (isDryRun() || !config.otxApiKey) {
    const hosting = String(indicator).startsWith('185.') || String(indicator).startsWith('45.')
    return {
      indicator,
      pulseCount: hosting ? 50 : 0,
      threatTags: hosting ? ['honeypot', 'dry-run'] : [],
      error: null,
      dryRun: true,
    }
  }
  try {
    const pathType = type === 'domain' ? 'domain' : type === 'IPv4' || type === 'ipv4' ? 'IPv4' : type
    const url = `${OTX_BASE}/indicators/${pathType}/${encodeURIComponent(indicator)}/general`
    const res = await fetch(url, {
      headers: { 'X-OTX-API-KEY': config.otxApiKey, Accept: 'application/json' },
    })
    if (!res.ok) {
      return { indicator, pulseCount: 0, threatTags: [], error: `OTX HTTP ${res.status}`, dryRun: false }
    }
    const body = await res.json()
    const tags = [
      ...(body?.pulse_info?.pulses || []).flatMap((p) => p.tags || []).slice(0, 12),
    ]
    return {
      indicator,
      pulseCount: Number(body?.pulse_info?.count || 0),
      threatTags: [...new Set(tags)].slice(0, 12),
      error: null,
      dryRun: false,
    }
  } catch (err) {
    return { indicator, pulseCount: 0, threatTags: [], error: `${err.name}: ${err.message}`, dryRun: false }
  }
}
