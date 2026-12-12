import crypto from 'crypto'
import { ObjectId } from 'mongodb'
import { config, isDryRun } from '../config.js'
import { auditLogs, osintReports, tickets } from '../db/mongo.js'
import { ingestManualAlert } from '../intel/alerts.js'
import { flattenExtracted, upsertIocs } from '../intel/iocs.js'
import { createTriageRun } from '../intel/triageStore.js'
import { buildDorks } from '../osint/dorks.js'
import { extractIocs } from '../osint/extractor.js'
import { evaluateVerdict } from './verdict.js'

export function selectPrimaryIndicator(iocs) {
  for (const key of ['domains', 'ips', 'emails', 'handles']) {
    const items = iocs[key] || []
    if (items.length) return items[0]
  }
  return null
}

export function computeFingerprint(indicator) {
  if (!indicator) return null
  return crypto.createHash('sha256').update(String(indicator).trim().toLowerCase()).digest('hex')
}

/** Dry-run / offline OSINT stubs — no WHOIS, ip-api, OTX, or Gemini. */
function stubOsint(iocs, primary) {
  const domain = (iocs.domains || [])[0]
  const ip = (iocs.ips || [])[0]
  const email = (iocs.emails || [])[0]
  const osint = { domain: null, ip: null, email: null, otx: null, dorks: primary ? buildDorks(primary) : [] }

  if (domain) {
    const young = /login|verify|secure|auth|billing/.test(domain)
    osint.domain = {
      domain,
      registrar: young ? null : 'Dry-Run Registrar',
      creationDate: young ? new Date(Date.now() - 5 * 86400000).toISOString() : '2015-01-01',
      ageDays: young ? 5 : 4000,
      youngDomain: young,
      sslCertCount: young ? 0 : 12,
      recentIssuers: [],
      errors: young ? ['WHOIS stub: dry-run'] : [],
      dryRun: true,
    }
    osint.otx = {
      indicator: domain,
      pulseCount: young ? 8 : 0,
      threatTags: young ? ['phishing', 'dry-run'] : [],
      error: null,
      dryRun: true,
    }
  }
  if (ip) {
    const hosting = ip.startsWith('185.') || ip.startsWith('45.')
    osint.ip = {
      ip,
      country: hosting ? 'Unknown' : 'US',
      isp: hosting ? 'Dry-Run Hosting' : 'Residential ISP',
      asn: hosting ? 'AS0000' : 'AS15169',
      isProxy: hosting,
      isHosting: hosting,
      isProxyOrHosting: hosting,
      dryRun: true,
    }
    if (!osint.otx) {
      osint.otx = {
        indicator: ip,
        pulseCount: hosting ? 50 : 0,
        threatTags: hosting ? ['honeypot', 'dry-run'] : [],
        error: null,
        dryRun: true,
      }
    }
  }
  if (email) {
    osint.email = {
      email,
      domain: email.split('@')[1],
      hasMx: true,
      hasSpf: false,
      hasDmarc: false,
      disposable: /mailinator|tempmail|guerrillamail/i.test(email),
      dryRun: true,
    }
  }
  return osint
}

function ruleHypothesis(subject, description) {
  const text = `${subject} ${description}`.trim()
  const hypothesis =
    `Investigate possible social-engineering activity described as: ${text.slice(0, 180)}. ` +
    'Pivot on actor handles, messaging platforms, and financial lure language without assuming network IOCs.'
  const queries = [
    `site:t.me "${(subject || 'ceo').slice(0, 40)}"`,
    `site:pastebin.com wire transfer impersonation`,
    `site:reddit.com phishing telegram`,
  ]
  return { hypothesis, queries }
}

export async function runTriageWorkflow({
  ticketId,
  subject,
  description,
  reporterEmail,
  forceRetriage = false,
  alertId: existingAlertId = null,
  skipAlertIngest = false,
}) {
  void forceRetriage
  const iocs = extractIocs(`${subject}\n${description}`, reporterEmail)
  // Guard: cap IOC lists
  for (const k of Object.keys(iocs)) iocs[k] = (iocs[k] || []).slice(0, 5)

  const primary = selectPrimaryIndicator(iocs)
  const hasExplicit = Boolean((iocs.domains || []).length || (iocs.ips || []).length || (iocs.emails || []).length)
  let branch = hasExplicit ? 'DETERMINISTIC' : 'LLM_HYPOTHESIS'
  const guardrailLogs = []

  let hypothesis = null
  let osint

  if (hasExplicit) {
    // Always stub external OSINT when dry-run; never call Gemini.
    osint = stubOsint(iocs, primary)
    if (isDryRun()) guardrailLogs.push('[DRY_RUN] Used stub OSINT (no WHOIS/OTX/ip-api calls).')
  } else {
    branch = 'LLM_HYPOTHESIS'
    const rb = ruleHypothesis(subject, description)
    hypothesis = rb.hypothesis
    osint = { domain: null, ip: null, email: null, otx: null, dorks: rb.queries.map((q) => ({ label: 'Pivot', url: `https://www.google.com/search?q=${encodeURIComponent(q)}` })) }
    guardrailLogs.push('[DRY_RUN] Rule-based hypothesis (Gemini skipped).')
  }

  const state = {
    subject,
    description,
    primary_indicator: primary,
    branch_used: branch,
    osint_results: osint,
    hypothesis,
  }
  const scored = evaluateVerdict(state)

  const now = new Date()
  const ticketOid = new ObjectId(ticketId)
  const fingerprint = computeFingerprint(primary)
  const slaDeadline =
    scored.verdict === 'MALICIOUS'
      ? new Date(now.getTime() + config.slaEscalationSeconds * 1000)
      : null

  await tickets().updateOne(
    { _id: ticketOid },
    {
      $set: {
        status: 'TRIAGED',
        priority: scored.priority,
        verdict: scored.verdict,
        riskScore: scored.risk_score,
        primaryIndicator: primary,
        fingerprint,
        slaDeadline,
        updatedAt: now,
      },
    },
  )

  await osintReports().insertOne({
    ticketId: ticketOid,
    branchUsed: branch,
    extractedIndicators: iocs,
    domainData: osint.domain,
    ipData: osint.ip,
    emailData: osint.email,
    otxData: osint.otx,
    dorks: osint.dorks || [],
    hypothesis,
    summaryMarkdown: scored.summary_markdown,
    guardrailLogs,
    riskScore: scored.risk_score,
    verdict: scored.verdict,
    completedAt: now,
  })

  // Structured Mongo: alert → iocs → triage_run (iocIds scanned)
  let alertId = existingAlertId || null
  if (!skipAlertIngest && !alertId) {
    try {
      const alertIngest = await ingestManualAlert({
        title: subject,
        description,
        reporterEmail,
        source: 'manual_triage',
        tags: ['helpdesk', 'triage'],
      })
      alertId = alertIngest.alert._id
    } catch (err) {
      console.error('[triage] alert ingest failed:', err.message)
    }
  }

  const { iocIds, docs: iocDocs } = await upsertIocs(flattenExtracted(iocs), { alertId })
  const triageRun = await createTriageRun({
    source: 'manual_triage',
    alertId,
    ticketId: ticketOid,
    iocItems: flattenExtracted(iocs),
    results: iocDocs.map((d) => ({
      value: d.value,
      type: d.type,
      risk: scored.verdict,
      notes: `Included in triage of ticket ${ticketId}`,
    })),
    verdict: scored.verdict,
    riskScore: scored.risk_score,
    summaryMarkdown: scored.summary_markdown,
    meta: { branchUsed: branch, primaryIndicator: primary },
  })

  await tickets().updateOne(
    { _id: ticketOid },
    {
      $set: {
        alertId,
        triageRunId: triageRun._id,
        iocIds,
        updatedAt: now,
      },
    },
  )

  await auditLogs().insertOne({
    ticketId: ticketOid,
    eventType: 'OSINT_COMPLETE',
    message: `Triage complete → ${scored.verdict} (risk ${scored.risk_score}/100) via ${branch}. alert=${alertId} triageRun=${triageRun._id} iocs=${iocIds.length}`,
    timestamp: now,
  })

  return {
    verdict: scored.verdict,
    riskScore: scored.risk_score,
    priority: scored.priority,
    primaryIndicator: primary,
    branchUsed: branch,
    alertId: alertId ? String(alertId) : null,
    triageRunId: String(triageRun._id),
    iocIds: iocIds.map(String),
  }
}
