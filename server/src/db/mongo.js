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

export function tickets() {
  return getDb().collection('tickets')
}
export function osintReports() {
  return getDb().collection('osint_reports')
}
export function auditLogs() {
  return getDb().collection('audit_logs')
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
