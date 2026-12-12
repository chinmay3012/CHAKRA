import { Router } from 'express'
import { alerts, iocs, triageRuns } from '../db/mongo.js'
import { ingestManualAlert, ingestOtxAlerts, listAlerts } from '../intel/alerts.js'
import { runOtxAutopilot } from '../intel/autopilot.js'
import { listTriageRuns } from '../intel/triageStore.js'
import { parseObjectId, serializeDoc } from '../utils/serialize.js'

const router = Router()

/**
 * AlienVault OTX autopilot (default):
 * ingest pulses → extract IOCs → ScanX hunt company logs → VT on hits → ticket if SUS/MAL.
 * Pass { autoScan: false } to only ingest/extract.
 */
router.post('/ingest-otx', async (req, res, next) => {
  try {
    const limit = Math.min(50, Math.max(1, Number(req.body?.limit || 20)))
    const autoScan = req.body?.autoScan !== false && req.body?.auto_scan !== false
    if (!autoScan) {
      const result = await ingestOtxAlerts({ limit })
      return res.json({ autopilot: false, ...result })
    }
    const result = await runOtxAutopilot({
      limit,
      ensureDemoLogs: req.body?.ensureDemoLogs !== false,
      createLocalTicket: req.body?.createLocalTicket !== false,
    })
    res.json(result)
  } catch (err) {
    next(err)
  }
})

/** Manual alert ingest */
router.post('/', async (req, res, next) => {
  try {
    const title = String(req.body.title || req.body.subject || '').trim()
    const description = String(req.body.description || '').trim()
    const reporterEmail = String(req.body.reporterEmail || req.body.reporter_email || '').trim() || null
    if (!title || !description) {
      return res.status(400).json({ detail: 'title and description are required' })
    }
    const result = await ingestManualAlert({
      title,
      description,
      reporterEmail,
      source: req.body.source || 'manual',
      tags: Array.isArray(req.body.tags) ? req.body.tags : [],
    })
    res.status(201).json({
      alert: serializeDoc(result.alert),
      iocIds: result.iocIds.map(String),
      iocs: result.iocs.map(serializeDoc),
      extracted: result.extracted,
    })
  } catch (err) {
    next(err)
  }
})

router.get('/', async (req, res, next) => {
  try {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)))
    const source = req.query.source ? String(req.query.source) : null
    const docs = await listAlerts({ limit, source })
    res.json(docs.map(serializeDoc))
  } catch (err) {
    next(err)
  }
})

router.get('/iocs', async (req, res, next) => {
  try {
    const limit = Math.min(500, Math.max(1, Number(req.query.limit || 100)))
    const docs = await iocs().find({}).sort({ lastSeenAt: -1 }).limit(limit).toArray()
    res.json(docs.map(serializeDoc))
  } catch (err) {
    next(err)
  }
})

router.get('/triage-runs', async (req, res, next) => {
  try {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)))
    const docs = await listTriageRuns(limit)
    res.json(docs.map(serializeDoc))
  } catch (err) {
    next(err)
  }
})

router.get('/:alertId', async (req, res, next) => {
  try {
    const alertOid = parseObjectId(req.params.alertId)
    const alert = await alerts().findOne({ _id: alertOid })
    if (!alert) return res.status(404).json({ detail: 'Alert not found' })
    const linkedIocs = alert.iocIds?.length
      ? await iocs().find({ _id: { $in: alert.iocIds } }).toArray()
      : []
    const runs = await triageRuns().find({ alertId: alertOid }).sort({ createdAt: -1 }).limit(20).toArray()
    res.json({
      alert: serializeDoc(alert),
      iocs: linkedIocs.map(serializeDoc),
      triageRuns: runs.map(serializeDoc),
    })
  } catch (err) {
    next(err)
  }
})

export default router
