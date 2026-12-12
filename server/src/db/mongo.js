import { MongoClient } from 'mongodb'
import { config } from '../config.js'

let client
let db

export async function connectMongo() {
  if (db) return db
  client = new MongoClient(config.mongoUri, { serverSelectionTimeoutMS: 15000 })
  await client.connect()
  db = client.db(config.mongoDbName)
  await ensureIndexes()
  return db
}

export function getDb() {
  if (!db) throw new Error('MongoDB not connected')
  return db
}

/** Analyst / ScanX work-queue tickets */
export function tickets() {
  return getDb().collection('tickets')
}
/** Legacy OSINT dossier blobs (kept for dossier UI) */
export function osintReports() {
  return getDb().collection('osint_reports')
}
export function auditLogs() {
  return getDb().collection('audit_logs')
}

/** AlienVault / manual / ScanX alert ingest */
export function alerts() {
  return getDb().collection('alerts')
}
/** Normalized IOCs extracted from alerts (and ScanX hunts) */
export function iocs() {
  return getDb().collection('iocs')
}
/** One document per triage / ScanX run — references alert + iocIds scanned */
export function triageRuns() {
  return getDb().collection('triage_runs')
}
/** ScanX SIEM findings mirrored into Mongo (source of truth for dashboard) */
export function findings() {
  return getDb().collection('findings')
}

async function ensureIndexes() {
  await tickets().createIndex({ ticketNumber: 1 }, { unique: true, name: 'ticket_number_unique' })
  await tickets().createIndex({ fingerprint: 1, createdAt: -1 }, { name: 'fingerprint_created' })
  await tickets().createIndex({ createdAt: -1 }, { name: 'created_at_desc' })
  await tickets().createIndex(
    { verdict: 1, status: 1, assignee: 1, escalationTier: 1, slaDeadline: 1 },
    { name: 'sla_escalation_lookup' },
  )
  await osintReports().createIndex({ ticketId: 1 }, { name: 'osint_ticket_id' })
  await auditLogs().createIndex({ ticketId: 1, timestamp: -1 }, { name: 'audit_ticket_time' })

  await alerts().createIndex({ source: 1, ingestedAt: -1 }, { name: 'alerts_source_time' })
  // Unique only when externalId is a real string (OTX pulse id).
  // sparse:true still indexes null — that caused E11000 on manual/scanx alerts.
  try {
    await alerts().dropIndex('alerts_external_unique')
  } catch {
    // index may not exist yet
  }
  // Clear legacy null externalIds so old docs don't fight a rebuilt index
  await alerts().updateMany({ externalId: null }, { $unset: { externalId: '' } })
  await alerts().createIndex(
    { externalId: 1, source: 1 },
    {
      unique: true,
      name: 'alerts_external_unique',
      partialFilterExpression: { externalId: { $type: 'string' } },
    },
  )
  await alerts().createIndex({ status: 1, ingestedAt: -1 }, { name: 'alerts_status_time' })

  await iocs().createIndex(
    { normalizedValue: 1, type: 1 },
    { unique: true, name: 'iocs_value_type_unique' },
  )
  await iocs().createIndex({ alertIds: 1 }, { name: 'iocs_alert_ids' })
  await iocs().createIndex({ lastSeenAt: -1 }, { name: 'iocs_last_seen' })

  await triageRuns().createIndex({ createdAt: -1 }, { name: 'triage_created' })
  await triageRuns().createIndex({ alertId: 1 }, { name: 'triage_alert' })
  await triageRuns().createIndex({ ticketId: 1 }, { name: 'triage_ticket' })
  await triageRuns().createIndex({ iocIds: 1 }, { name: 'triage_ioc_ids' })
  await triageRuns().createIndex({ scanId: 1 }, { name: 'triage_scan_id' })

  await findings().createIndex({ createdAt: -1 }, { name: 'findings_created' })
  await findings().createIndex({ scanId: 1 }, { name: 'findings_scan' })
  await findings().createIndex({ iocId: 1 }, { name: 'findings_ioc' })
  await findings().createIndex({ indicator: 1, createdAt: -1 }, { name: 'findings_indicator' })
}

export async function closeMongo() {
  if (client) {
    await client.close()
    client = null
    db = null
  }
}

export async function nextTicketNumber() {
  const counters = getDb().collection('counters')
  const doc = await counters.findOneAndUpdate(
    { _id: 'ticket_number' },
    { $inc: { seq: 1 } },
    { upsert: true, returnDocument: 'after' },
  )
  const seq = Number(doc.seq || doc.value?.seq || 1)
  return `CHK-${1000 + seq}`
}

export async function resetMongoWorkspace() {
  const t = await tickets().deleteMany({})
  const r = await osintReports().deleteMany({})
  const a = await auditLogs().deleteMany({})
  const al = await alerts().deleteMany({})
  const i = await iocs().deleteMany({})
  const tr = await triageRuns().deleteMany({})
  const f = await findings().deleteMany({})
  await getDb().collection('counters').deleteMany({})
  return {
    tickets: t.deletedCount,
    osintReports: r.deletedCount,
    auditLogs: a.deletedCount,
    alerts: al.deletedCount,
    iocs: i.deletedCount,
    triageRuns: tr.deletedCount,
    findings: f.deletedCount,
  }
}
