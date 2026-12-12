import { ObjectId } from 'mongodb'
import { iocs } from '../db/mongo.js'
import { extractIocs, isDomain } from '../osint/extractor.js'

export function normalizeIocType(value, hintedType = 'auto') {
  const v = String(value || '').trim()
  let type = String(hintedType || 'auto').trim().toLowerCase()
  if (type === 'auto' || type === 'unknown') {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(v)) type = 'ipv4'
    else if (isDomain(v)) type = 'domain'
    else if (v.includes('@')) type = 'email'
    else type = 'other'
  }
  if (type === 'ip' || type === 'ipv4' || type === 'IPv4'.toLowerCase()) type = 'ipv4'
  if (type === 'hostname') type = 'domain'
  return type
}

export function flattenExtracted(extracted = {}) {
  const items = []
  for (const value of extracted.domains || []) items.push({ value, type: 'domain' })
  for (const value of extracted.ips || []) items.push({ value, type: 'ipv4' })
  for (const value of extracted.emails || []) items.push({ value, type: 'email' })
  for (const value of extracted.handles || []) items.push({ value, type: 'handle' })
  return items
}

/**
 * Upsert IOCs and optionally link them to an alert.
 * @returns {Promise<{ iocIds: ObjectId[], docs: object[] }>}
 */
export async function upsertIocs(rawItems = [], { alertId = null } = {}) {
  const now = new Date()
  const iocIds = []
  const docs = []
  const seen = new Set()

  for (const item of rawItems) {
    const value = String(item.value || item.indicator || '').trim()
    if (!value) continue
    const type = normalizeIocType(value, item.type || item.indicatorType)
    const normalizedValue = value.toLowerCase()
    const key = `${type}|${normalizedValue}`
    if (seen.has(key)) continue
    seen.add(key)

    const filter = { normalizedValue, type }
    const existing = await iocs().findOne(filter)
    if (existing) {
      const patch = {
        $set: { value, lastSeenAt: now },
        $inc: { occurrenceCount: 1 },
      }
      if (alertId) {
        patch.$addToSet = {
          alertIds: alertId instanceof ObjectId ? alertId : new ObjectId(alertId),
        }
      }
      await iocs().updateOne({ _id: existing._id }, patch)
      const doc = await iocs().findOne({ _id: existing._id })
      iocIds.push(doc._id)
      docs.push(doc)
    } else {
      const insertDoc = {
        value,
        normalizedValue,
        type,
        firstSeenAt: now,
        lastSeenAt: now,
        occurrenceCount: 1,
        alertIds: alertId
          ? [alertId instanceof ObjectId ? alertId : new ObjectId(alertId)]
          : [],
        meta: {},
      }
      const inserted = await iocs().insertOne(insertDoc)
      const doc = { ...insertDoc, _id: inserted.insertedId }
      iocIds.push(doc._id)
      docs.push(doc)
    }
  }

  return { iocIds, docs }
}

export async function upsertIocsFromText(text, { alertId = null, reporterEmail = null } = {}) {
  const extracted = extractIocs(text || '', reporterEmail)
  return {
    extracted,
    ...(await upsertIocs(flattenExtracted(extracted), { alertId })),
  }
}

export async function getIocsByIds(ids = []) {
  const objectIds = ids
    .map((id) => (id instanceof ObjectId ? id : ObjectId.isValid(id) ? new ObjectId(id) : null))
    .filter(Boolean)
  if (!objectIds.length) return []
  return iocs().find({ _id: { $in: objectIds } }).toArray()
}
