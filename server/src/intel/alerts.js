import { alerts } from '../db/mongo.js'
import { upsertIocs, upsertIocsFromText } from './iocs.js'
import { fetchSubscribedPulses } from './otx.js'

function pulseToAlertDoc(pulse, now) {
  const indicators = Array.isArray(pulse.indicators) ? pulse.indicators : []
  const description = [
    pulse.description || '',
    indicators.length
      ? `Indicators:\n${indicators.map((i) => `- ${i.type}: ${i.indicator}`).join('\n')}`
      : '',
  ]
    .filter(Boolean)
    .join('\n\n')

  return {
    source: 'alienvault_otx',
    externalId: String(pulse.id || pulse.pulse_id || ''),
    title: String(pulse.name || 'OTX pulse').slice(0, 400),
    description: description.slice(0, 20000),
    tags: Array.isArray(pulse.tags) ? pulse.tags.slice(0, 40) : [],
    adversary: pulse.adversary || null,
    targetedCountries: pulse.targeted_countries || pulse.targetedCountries || [],
    raw: {
      id: pulse.id,
      name: pulse.name,
      created: pulse.created,
      modified: pulse.modified,
      indicatorCount: indicators.length,
    },
    otxIndicators: indicators.map((i) => ({
      type: i.type,
      value: i.indicator || i.value,
    })),
    status: 'new',
    iocIds: [],
    ingestedAt: now,
    updatedAt: now,
  }
}

/**
 * Ingest AlienVault OTX subscribed pulses → alerts + extract IOCs.
 */
export async function ingestOtxAlerts({ limit = 20 } = {}) {
  const now = new Date()
  const fetched = await fetchSubscribedPulses({ limit })
  const created = []
  const updated = []
  const errors = []
  const indicators = []
  const seenIoc = new Set()

  for (const pulse of fetched.pulses || []) {
    try {
      const base = pulseToAlertDoc(pulse, now)
      if (!base.externalId) {
        base.externalId = `anon-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
      }

      const existing = await alerts().findOne({
        source: 'alienvault_otx',
        externalId: base.externalId,
      })

      let alertId
      if (existing) {
        await alerts().updateOne(
          { _id: existing._id },
          {
            $set: {
              title: base.title,
              description: base.description,
              tags: base.tags,
              adversary: base.adversary,
              targetedCountries: base.targetedCountries,
              raw: base.raw,
              otxIndicators: base.otxIndicators,
              updatedAt: now,
            },
          },
        )
        alertId = existing._id
        updated.push(String(alertId))
      } else {
        const insert = await alerts().insertOne(base)
        alertId = insert.insertedId
        created.push(String(alertId))
      }

      const fromPulse = (base.otxIndicators || []).map((i) => ({
        value: i.value,
        type: i.type,
      }))
      const fromText = await upsertIocsFromText(`${base.title}\n${base.description}`, {
        alertId,
      })
      const merged = await upsertIocs(
        [...fromPulse, ...flattenSafe(fromText.docs)],
        { alertId },
      )

      for (const item of [...fromPulse, ...flattenSafe(merged.docs)]) {
        const value = String(item.value || '').trim()
        if (!value) continue
        const key = value.toLowerCase()
        if (seenIoc.has(key)) continue
        seenIoc.add(key)
        indicators.push({ value, type: item.type || 'auto' })
      }

      await alerts().updateOne(
        { _id: alertId },
        {
          $set: {
            iocIds: merged.iocIds,
            status: 'ioc_extracted',
            updatedAt: new Date(),
          },
        },
      )
    } catch (err) {
      errors.push(`${err.name}: ${err.message}`)
    }
  }

  return {
    dryRun: fetched.dryRun,
    otxError: fetched.error || null,
    createdCount: created.length,
    updatedCount: updated.length,
    created,
    updated,
    indicators,
    errors,
  }
}

function flattenSafe(docs) {
  return (docs || []).map((d) => ({ value: d.value, type: d.type }))
}

/** Manual analyst alert → alerts + iocs */
export async function ingestManualAlert({
  title,
  description,
  reporterEmail = null,
  source = 'manual',
  tags = [],
} = {}) {
  const now = new Date()
  // Do NOT set externalId: null — sparse/partial unique indexes treat null as a real
  // value and the 2nd manual/scanx alert then hits E11000 on { externalId: null, source }.
  const doc = {
    source,
    title: String(title || '').slice(0, 400),
    description: String(description || '').slice(0, 20000),
    tags,
    adversary: null,
    targetedCountries: [],
    raw: { reporterEmail },
    otxIndicators: [],
    status: 'new',
    iocIds: [],
    ingestedAt: now,
    updatedAt: now,
  }
  const insert = await alerts().insertOne(doc)
  const { iocIds, extracted, docs } = await upsertIocsFromText(`${doc.title}\n${doc.description}`, {
    alertId: insert.insertedId,
    reporterEmail,
  })
  await alerts().updateOne(
    { _id: insert.insertedId },
    { $set: { iocIds, status: 'ioc_extracted', updatedAt: new Date() } },
  )
  return {
    alert: { ...doc, _id: insert.insertedId, iocIds, status: 'ioc_extracted' },
    iocIds,
    iocs: docs,
    extracted,
  }
}

export async function listAlerts({ limit = 50, source = null } = {}) {
  const query = {}
  if (source) query.source = source
  return alerts().find(query).sort({ ingestedAt: -1 }).limit(limit).toArray()
}
