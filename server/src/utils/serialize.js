import { ObjectId } from 'mongodb'

export function serializeDoc(doc) {
  if (doc == null) return null
  if (Array.isArray(doc)) return doc.map(serializeDoc)
  if (doc instanceof Date) return doc.toISOString().replace(/\.\d{3}Z$/, 'Z').replace(/Z$/, 'Z')
  if (doc instanceof ObjectId) return String(doc)
  if (typeof doc !== 'object') return doc
  const out = {}
  for (const [key, value] of Object.entries(doc)) {
    if (value instanceof ObjectId) out[key] = String(value)
    else if (value instanceof Date) {
      const iso = value.toISOString()
      out[key] = iso.endsWith('Z') ? iso.replace(/\.\d{3}Z$/, 'Z') : iso
    } else if (Array.isArray(value)) out[key] = value.map((v) => (v && typeof v === 'object' ? serializeDoc(v) : v))
    else if (value && typeof value === 'object') out[key] = serializeDoc(value)
    else out[key] = value
  }
  if (out._id && !out.id) out.id = out._id
  return out
}

export function parseObjectId(id) {
  if (!ObjectId.isValid(id)) {
    const err = new Error('Invalid ticket_id format')
    err.status = 400
    throw err
  }
  return new ObjectId(id)
}
