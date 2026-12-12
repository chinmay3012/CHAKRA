import { randomUUID } from 'crypto'
import { config, isDryRun } from '../config.js'
import { createZohoTicket } from '../helpdesk/zoho.js'
import { ingestManualAlert } from '../intel/alerts.js'
import { upsertIocs } from '../intel/iocs.js'
import { createTriageRun, persistMongoFinding } from '../intel/triageStore.js'
import { extractIocs, isDomain } from '../osint/extractor.js'
import { lookupReputation } from '../reputation/virustotal.js'
import { quotaStatus } from '../reputation/vtQuota.js'
import { persistFinding, runScanx, siemStats } from './scanx.js'
import { PLANTED_IOCS, seedDemoLogs } from './seed.js'
import { nextTicketNumber, tickets, auditLogs } from '../db/mongo.js'
import { runTriageWorkflow, selectPrimaryIndicator, computeFingerprint } from '../triage/workflow.js'

const DEFAULT_DEMO_IOCS = [
  { value: '185.220.101.4', type: 'IPv4' },
  { value: 'secure-login-verify-auth.com', type: 'domain' },
  { value: '45.33.32.156', type: 'IPv4' },
  { value: 'nonexistent-vendor-xyz.invalid', type: 'domain' },
  { value: '203.0.113.50', type: 'IPv4' },
]

function normalizeIndicators(raw) {
  const out = []
  const seen = new Set()
  for (const item of raw || []) {
    const value = String(item.value || item.indicator || '').trim()
    if (!value) continue
    const key = value.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    let itype = String(item.type || item.indicatorType || 'auto').trim()
    if (itype === 'auto') {
      if (/^\d+\.\d+\.\d+\.\d+$/.test(value)) itype = 'IPv4'
      else if (isDomain(value)) itype = 'domain'
    }
    out.push({ value, type: itype })
  }
  return out
}

export function indicatorsFromText(text) {
  const extracted = extractIocs(text || '')
  const items = [
    ...(extracted.domains || []).map((d) => ({ value: d, type: 'domain' })),
    ...(extracted.ips || []).map((ip) => ({ value: ip, type: 'IPv4' })),
  ]
  return normalizeIndicators(items)
}

async function createLocalTicket({ subject, description, reporter, alertId = null }) {
  try {
    const now = new Date()
    const extracted = extractIocs(`${subject}\n${description}`, reporter)
    const primary = selectPrimaryIndicator(extracted)
    const fingerprint = computeFingerprint(primary)
    const ticketNumber = await nextTicketNumber()
    const doc = {
      ticketNumber,
      subject: subject.slice(0, 300),
      description: description.slice(0, 20000),
      reporterEmail: reporter,
      status: 'PROCESSING',
      priority: 'Medium',
      verdict: 'PENDING',
      riskScore: 0,
      primaryIndicator: primary,
      fingerprint,
      occurrenceCount: 1,
      escalationTier: 1,
      assignee: null,
      slaDeadline: null,
      alertId: alertId || null,
      createdAt: now,
      updatedAt: now,
    }
    const insert = await tickets().insertOne(doc)
    await auditLogs().insertOne({
      ticketId: insert.insertedId,
      eventType: 'INGESTED',
      message: `Ticket ${ticketNumber} auto-ingested by ScanX pipeline.`,
      timestamp: now,
    })
    await runTriageWorkflow({
      ticketId: String(insert.insertedId),
      subject: doc.subject,
      description: doc.description,
      reporterEmail: reporter,
      forceRetriage: false,
      alertId,
      skipAlertIngest: Boolean(alertId),
    })
    const saved = await tickets().findOne({ _id: insert.insertedId })
    return {
      id: String(insert.insertedId),
      ticketNumber: saved?.ticketNumber || ticketNumber,
      verdict: saved?.verdict,
      riskScore: saved?.riskScore,
    }
  } catch (err) {
    console.error('[ScanX] createLocalTicket failed:', err)
    return { id: null, ticketNumber: null, error: `${err.name}: ${err.message}` }
  }
}

function ticketBody({ hit, reputation, notes, scanId }) {
  const parts = [
    'Chakra autonomous threat pipeline finding',
    `Scan ID: ${scanId}`,
    `Indicator: ${hit.indicator}`,
    `Type: ${hit.indicatorType}`,
    notes,
    `SQL used:\n${hit.sql || ''}`,
  ]
  if (hit.matches?.length) parts.push(`SIEM matches:\n${JSON.stringify(hit.matches.slice(0, 5), null, 2)}`)
  if (reputation) parts.push(`Reputation:\n${JSON.stringify(reputation, null, 2)}`)
  return parts.join('\n\n')
}

export async function runThreatScan({
  indicators = null,
  useOtx = true,
  ensureDemoLogs = true,
  createLocalTicketFlag = true,
} = {}) {
  void useOtx // OTX enrichment skipped in dry-run / Node port default
  if (ensureDemoLogs) {
    const stats = siemStats()
    const total = Object.entries(stats.counts)
      .filter(([k]) => k !== 'findings')
      .reduce((a, [, v]) => a + v, 0)
    if (total === 0) seedDemoLogs({ reset: true })
  }

  const scanId = randomUUID()
  const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')
  const iocs = indicators?.length ? normalizeIndicators(indicators) : [...DEFAULT_DEMO_IOCS]

  const alertIngest = await ingestManualAlert({
    title: `[ScanX] Threat hunt ${scanId.slice(0, 8)}`,
    description: `ScanX SIEM hunt over indicators:\n${iocs.map((i) => `- ${i.type}: ${i.value}`).join('\n')}`,
    reporterEmail: 'scanx@chakra.local',
    source: 'scanx',
    tags: ['scanx', 'siem-hunt'],
  })
  const alertId = alertIngest.alert._id
  const { docs: huntIocDocs } = await upsertIocs(
    iocs.map((i) => ({ value: i.value, type: i.type })),
    { alertId },
  )
  const iocByValue = new Map(
    huntIocDocs.map((d) => [String(d.normalizedValue || d.value).toLowerCase(), d]),
  )

  const scan = runScanx(iocs)
  const findings = []
  const ticketsCreated = []
  const triageResults = []
  let vtLookupsThisScan = 0
  const vtCap = Math.max(0, config.vtMaxPerScan)

  for (const hit of scan.matched) {
    let rep
    if (vtLookupsThisScan < vtCap) {
      // allowLive=false unless DRY_RUN is off — never burns VT in dry-run
      rep = await lookupReputation(hit.indicator, hit.indicatorType || 'auto', {
        allowLive: !isDryRun(),
      })
      vtLookupsThisScan += 1
    } else {
      rep = {
        indicator: hit.indicator,
        provider: null,
        verdict: 'UNKNOWN',
        skipped: true,
        error: `Per-scan VirusTotal cap reached (${vtCap}).`,
        quota: quotaStatus(),
      }
    }

    const verdict = String(rep.verdict || 'UNKNOWN').toUpperCase()
    const isBad = verdict === 'MALICIOUS' || verdict === 'SUSPICIOUS'
    const matchStatus = isBad ? 'HIT_BAD_REPUTATION' : 'HIT_CLEAN_OR_UNKNOWN'
    const notes =
      `ScanX matched indicator in SQL SIEM (${hit.matchCount} row(s)). ` +
      `Reputation=${verdict} via ${rep.provider || 'n/a'}. ` +
      `${isBad ? 'Ticket raised.' : 'No ticket — not SUS/MAL.'} ` +
      `${rep.error || ''}`.trim()

    let zoho = null
    let local = null
    if (isBad) {
      zoho = await createZohoTicket({
        subject: `[Chakra ScanX] ${verdict}: ${hit.indicator} in SIEM`,
        description: ticketBody({ hit, reputation: rep, notes, scanId }),
        priority: verdict === 'MALICIOUS' ? 'Urgent' : 'High',
        allowLive: !isDryRun(),
      })
      if (createLocalTicketFlag) {
        local = await createLocalTicket({
          subject: `SIEM ${verdict}: ${hit.indicator}`,
          description: `${notes}\nSQL:\n${hit.sql}\nRep: ${JSON.stringify(rep)}`,
          reporter: 'scanx@chakra.local',
          alertId,
        })
      }
    }

    const finding = {
      created_at: now,
      scan_id: scanId,
      indicator: hit.indicator,
      indicator_type: hit.indicatorType || 'unknown',
      match_status: matchStatus,
      reputation: JSON.stringify(rep).slice(0, 2000),
      risk: verdict === 'UNKNOWN' && rep.skipped ? 'UNKNOWN' : verdict === 'UNKNOWN' ? 'CLEAN' : verdict,
      sql_used: hit.sql,
      match_count: hit.matchCount || 0,
      match_preview: hit.matches?.slice(0, 5) || [],
      zoho_ticket_id: zoho?.ticketId || zoho?.ticketNumber || null,
      local_ticket_id: local?.id || null,
      notes,
    }
    finding.id = persistFinding(finding)
    finding.reputationDetail = rep
    finding.zoho = zoho
    finding.localTicket = local
    findings.push(finding)
    triageResults.push({
      indicator: hit.indicator,
      type: hit.indicatorType,
      match_status: matchStatus,
      risk: finding.risk,
      reputation: rep,
      zoho_ticket_id: finding.zoho_ticket_id,
      local_ticket_id: finding.local_ticket_id,
      notes,
    })
    if (isBad) ticketsCreated.push({ indicator: hit.indicator, zoho, local })
  }

  for (const miss of scan.unmatched) {
    const finding = {
      created_at: now,
      scan_id: scanId,
      indicator: miss.indicator,
      indicator_type: miss.indicatorType || 'unknown',
      match_status: 'MISS_NOT_IN_SIEM',
      reputation: null,
      risk: 'CLEAN',
      sql_used: miss.sql,
      match_count: 0,
      match_preview: [],
      zoho_ticket_id: null,
      local_ticket_id: null,
      notes:
        'Not found in SIEM logs. No VirusTotal lookup (quota reserved for SIEM hits). No ticket raised.',
    }
    finding.id = persistFinding(finding)
    findings.push(finding)
    triageResults.push({
      indicator: miss.indicator,
      type: miss.indicatorType,
      match_status: finding.match_status,
      risk: finding.risk,
      reputation: null,
      zoho_ticket_id: null,
      local_ticket_id: null,
      notes: finding.notes,
    })
  }

  const worst = findings.some((f) => f.risk === 'MALICIOUS')
    ? 'MALICIOUS'
    : findings.some((f) => f.risk === 'SUSPICIOUS')
      ? 'SUSPICIOUS'
      : 'CLEAN'

  const triageRun = await createTriageRun({
    source: 'scanx',
    alertId,
    scanId,
    iocItems: iocs.map((i) => ({ value: i.value, type: i.type })),
    results: triageResults,
    verdict: worst,
    riskScore: worst === 'MALICIOUS' ? 90 : worst === 'SUSPICIOUS' ? 65 : 10,
    summaryMarkdown: `ScanX hunt \`${scanId}\` — ${findings.length} finding(s), ${ticketsCreated.length} ticket(s).`,
    meta: { matchedCount: scan.matchedCount, unmatchedCount: scan.unmatchedCount },
  })

  for (const finding of findings) {
    const ioc = iocByValue.get(String(finding.indicator).toLowerCase())
    const mongoDoc = await persistMongoFinding(finding, {
      iocId: ioc?._id || null,
      triageRunId: triageRun._id,
    })
    finding.mongoId = String(mongoDoc._id)
    finding.iocId = ioc?._id ? String(ioc._id) : null
  }

  return {
    scanId,
    alertId: String(alertId),
    triageRunId: String(triageRun._id),
    iocIds: huntIocDocs.map((d) => String(d._id)),
    plantedIocs: PLANTED_IOCS,
    indicators: iocs,
    otxEnrichment: [],
    scanx: {
      scanned: scan.scanned,
      matchedCount: scan.matchedCount,
      unmatchedCount: scan.unmatchedCount,
      results: scan.results,
    },
    findings,
    ticketsCreated,
    vtQuota: quotaStatus(),
    vtLookupsThisScan,
    dryRun: isDryRun(),
    integrations: {
      otxConfigured: Boolean(config.otxApiKey) && !isDryRun(),
      geminiConfigured: false,
      virustotalConfigured: Boolean(config.virustotalApiKey) && !isDryRun(),
      zohoConfigured: !isDryRun(),
      dryRun: isDryRun(),
    },
  }
}

