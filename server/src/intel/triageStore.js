import { ObjectId } from 'mongodb'
import { alerts, findings, triageRuns } from '../db/mongo.js'
import { upsertIocs } from './iocs.js'

/**
 * Persist a triage / ScanX run with the IOC ids that were scanned.
 */
export async function createTriageRun({
  source = 'manual_triage',
  alertId = null,
  ticketId = null,
  scanId = null,
  iocItems = [],
  results = [],
  verdict = null,
  riskScore = null,
  summaryMarkdown = null,
  meta = {},
} = {}) {
  const now = new Date()
  const { iocIds, docs } = await upsertIocs(iocItems, {
    alertId: alertId || undefined,
  })

  // Map results onto ioc ids when possible
  const byValue = new Map(docs.map((d) => [String(d.normalizedValue || d.value).toLowerCase(), d]))
  const enrichedResults = (results || []).map((r) => {
    const key = String(r.value || r.indicator || '').toLowerCase()
    const ioc = byValue.get(key)
    return {
      iocId: ioc?._id || (r.iocId ? new ObjectId(String(r.iocId)) : null),
      value: r.value || r.indicator || null,
      type: r.type || r.indicator_type || null,
      matchStatus: r.matchStatus || r.match_status || null,
      risk: r.risk || r.verdict || null,
      reputation: r.reputation || null,
      zohoTicketId: r.zohoTicketId || r.zoho_ticket_id || null,
      localTicketId: r.localTicketId || r.local_ticket_id || null,
      notes: r.notes || null,
    }
  })

  const run = {
    source,
    alertId: alertId ? (alertId instanceof ObjectId ? alertId : new ObjectId(String(alertId))) : null,
    ticketId: ticketId
      ? ticketId instanceof ObjectId
        ? ticketId
        : new ObjectId(String(ticketId))
      : null,
    scanId: scanId || null,
    iocIds,
    iocsScanned: docs.map((d) => ({
      iocId: d._id,
      value: d.value,
      type: d.type,
    })),
    results: enrichedResults,
    verdict,
    riskScore,
    summaryMarkdown,
    meta,
    createdAt: now,
    completedAt: now,
  }

  const insert = await triageRuns().insertOne(run)

  if (run.alertId) {
    await alerts().updateOne(
      { _id: run.alertId },
      {
        $set: { status: 'triaged', lastTriageRunId: insert.insertedId, updatedAt: now },
        $addToSet: { triageRunIds: insert.insertedId },
      },
    )
  }

  return { ...run, _id: insert.insertedId }
}

/** Mirror a ScanX finding into Mongo findings (+ link ioc). */
export async function persistMongoFinding(finding, { iocId = null, triageRunId = null } = {}) {
  const now = new Date()
  const doc = {
    createdAt: finding.created_at ? new Date(finding.created_at) : now,
    scanId: finding.scan_id || null,
    indicator: finding.indicator,
    indicatorType: finding.indicator_type || null,
    matchStatus: finding.match_status || null,
    reputation: finding.reputation ?? null,
    risk: finding.risk || 'UNKNOWN',
    sqlUsed: finding.sql_used || null,
    matchCount: Number(finding.match_count || 0),
    matchPreview: finding.match_preview || [],
    zohoTicketId: finding.zoho_ticket_id || null,
    localTicketId: finding.local_ticket_id || null,
    notes: finding.notes || null,
    iocId: iocId || null,
    triageRunId: triageRunId || null,
    sqliteFindingId: finding.id ?? null,
  }
  const insert = await findings().insertOne(doc)
  return { ...doc, _id: insert.insertedId }
}

export async function listMongoFindings(limit = 50) {
  return findings().find({}).sort({ createdAt: -1 }).limit(limit).toArray()
}

export async function listTriageRuns(limit = 50) {
  return triageRuns().find({}).sort({ createdAt: -1 }).limit(limit).toArray()
}
