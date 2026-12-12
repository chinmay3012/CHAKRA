import { Router } from 'express'
import { config } from '../config.js'
import { auditLogs, nextTicketNumber, osintReports, tickets } from '../db/mongo.js'
import { extractIocs } from '../osint/extractor.js'
import {
  computeFingerprint,
  runTriageWorkflow,
  selectPrimaryIndicator,
} from '../triage/workflow.js'
import { parseObjectId, serializeDoc } from '../utils/serialize.js'

const router = Router()

router.post('/', async (req, res, next) => {
  try {
    const subject = String(req.body.subject || '').trim()
    const description = String(req.body.description || '').trim()
    const reporterEmail = String(req.body.reporterEmail || req.body.reporter_email || '').trim()
    const forceRetriage = Boolean(req.body.forceRetriage || req.body.force_retriage)
    if (!subject || !description || !reporterEmail) {
      return res.status(400).json({ detail: 'subject, description, and reporterEmail are required' })
    }

    const now = new Date()
    const extracted = extractIocs(`${subject}\n${description}`, reporterEmail)
    const primaryIndicator = selectPrimaryIndicator(extracted)
    const fingerprint = computeFingerprint(primaryIndicator)

    if (fingerprint && !forceRetriage) {
      const windowStart = new Date(now.getTime() - config.dedupWindowMinutes * 60_000)
      const existing = await tickets().findOne(
        {
          fingerprint,
          status: { $in: ['PROCESSING', 'TRIAGED', 'ESCALATED'] },
          createdAt: { $gte: windowStart },
        },
        { sort: { createdAt: -1 } },
      )
      if (existing) {
        const updated = await tickets().findOneAndUpdate(
          { _id: existing._id },
          { $inc: { occurrenceCount: 1 }, $set: { updatedAt: now } },
          { returnDocument: 'after' },
        )
        await auditLogs().insertOne({
          ticketId: existing._id,
          eventType: 'DEDUPED',
          message: `Merged duplicate report for indicator \`${primaryIndicator}\` (occurrenceCount=${updated.occurrenceCount}).`,
          timestamp: now,
        })
        return res.json({ deduplicated: true, ticket: serializeDoc(updated) })
      }
    }

    const ticketNumber = await nextTicketNumber()
    const ticketDoc = {
      ticketNumber,
      subject,
      description,
      reporterEmail,
      status: 'PROCESSING',
      priority: 'Medium',
      verdict: 'PENDING',
      riskScore: 0,
      primaryIndicator,
      fingerprint,
      occurrenceCount: 1,
      escalationTier: 1,
      assignee: null,
      slaDeadline: null,
      createdAt: now,
      updatedAt: now,
    }
    const insert = await tickets().insertOne(ticketDoc)
    await auditLogs().insertOne({
      ticketId: insert.insertedId,
      eventType: 'INGESTED',
      message: `Ticket ${ticketNumber} ingested from ${reporterEmail}.`,
      timestamp: now,
    })

    await runTriageWorkflow({
      ticketId: String(insert.insertedId),
      subject,
      description,
      reporterEmail,
      forceRetriage,
    })

    const triaged = await tickets().findOne({ _id: insert.insertedId })
    return res.json({ deduplicated: false, ticket: serializeDoc(triaged) })
  } catch (err) {
    next(err)
  }
})

router.get('/', async (req, res, next) => {
  try {
    const query = {}
    if (req.query.verdict) query.verdict = String(req.query.verdict).toUpperCase()
    if (req.query.status) query.status = String(req.query.status).toUpperCase()
    const docs = await tickets().find(query).sort({ createdAt: -1 }).limit(500).toArray()
    res.json(docs.map(serializeDoc))
  } catch (err) {
    next(err)
  }
})

router.delete('/reset', async (_req, res, next) => {
  try {
    const { resetMongoWorkspace } = await import('../db/mongo.js')
    const deleted = await resetMongoWorkspace()

    // Also clear SQLite SIEM findings mirror (logs can stay for re-hunt demos)
    let sqliteFindings = 0
    try {
      const { getSiem, initSiem } = await import('../db/siem.js')
      initSiem()
      const info = getSiem().prepare('DELETE FROM findings').run()
      sqliteFindings = info.changes || 0
    } catch {
      sqliteFindings = 0
    }

    res.json({
      status: 'reset',
      deleted: { ...deleted, sqliteFindings },
    })
  } catch (err) {
    next(err)
  }
})

router.get('/:ticketId', async (req, res, next) => {
  try {
    const ticketOid = parseObjectId(req.params.ticketId)
    const ticket = await tickets().findOne({ _id: ticketOid })
    if (!ticket) return res.status(404).json({ detail: 'Ticket not found' })
    const report = await osintReports().findOne({ ticketId: ticketOid }, { sort: { completedAt: -1 } })
    const audits = await auditLogs().find({ ticketId: ticketOid }).sort({ timestamp: 1 }).limit(200).toArray()
    res.json({
      ticket: serializeDoc(ticket),
      osintReport: serializeDoc(report),
      auditLogs: audits.map(serializeDoc),
    })
  } catch (err) {
    next(err)
  }
})

router.post('/:ticketId/retriage', async (req, res, next) => {
  try {
    const ticketOid = parseObjectId(req.params.ticketId)
    const ticket = await tickets().findOne({ _id: ticketOid })
    if (!ticket) return res.status(404).json({ detail: 'Ticket not found' })
    const now = new Date()
    await tickets().updateOne({ _id: ticketOid }, { $set: { status: 'PROCESSING', updatedAt: now } })
    await auditLogs().insertOne({
      ticketId: ticketOid,
      eventType: 'INGESTED',
      message: `Manual re-triage triggered for ${ticket.ticketNumber}.`,
      timestamp: now,
    })
    await runTriageWorkflow({
      ticketId: String(ticketOid),
      subject: ticket.subject,
      description: ticket.description,
      reporterEmail: ticket.reporterEmail,
      forceRetriage: true,
    })
    const report = await osintReports().findOne({ ticketId: ticketOid }, { sort: { completedAt: -1 } })
    const audits = await auditLogs().find({ ticketId: ticketOid }).sort({ timestamp: 1 }).limit(200).toArray()
    const updated = await tickets().findOne({ _id: ticketOid })
    res.json({
      ticket: serializeDoc(updated),
      osintReport: serializeDoc(report),
      auditLogs: audits.map(serializeDoc),
    })
  } catch (err) {
    next(err)
  }
})

router.patch('/:ticketId', async (req, res, next) => {
  try {
    const ticketOid = parseObjectId(req.params.ticketId)
    const existing = await tickets().findOne({ _id: ticketOid })
    if (!existing) return res.status(404).json({ detail: 'Ticket not found' })
    const now = new Date()
    const updates = { updatedAt: now }
    const events = []
    if (req.body.status != null) {
      updates.status = String(req.body.status).toUpperCase()
      if (updates.status === 'RESOLVED') {
        events.push(['RESOLVED', `Ticket ${existing.ticketNumber} marked RESOLVED.`])
      }
    }
    if (req.body.priority != null) updates.priority = req.body.priority
    if (req.body.assignee != null) {
      const assignee = String(req.body.assignee).trim() || null
      updates.assignee = assignee
      if (assignee) events.push(['ASSIGNED', `Assigned to ${assignee}; automatic SLA escalation paused.`])
    }
    const updated = await tickets().findOneAndUpdate(
      { _id: ticketOid },
      { $set: updates },
      { returnDocument: 'after' },
    )
    for (const [eventType, message] of events) {
      await auditLogs().insertOne({ ticketId: ticketOid, eventType, message, timestamp: now })
    }
    res.json(serializeDoc(updated))
  } catch (err) {
    next(err)
  }
})

export default router
