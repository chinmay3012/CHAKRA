import { Router } from 'express'
import { config, isDryRun, zohoConfigured } from '../config.js'
import { quotaStatus } from '../reputation/vtQuota.js'
import { ingestLogs } from '../siem/ingest.js'
import { indicatorsFromText, runThreatScan } from '../siem/pipeline.js'
import { listFindings, siemStats } from '../siem/scanx.js'
import { seedDemoLogs } from '../siem/seed.js'

const router = Router()

router.get('/stats', (_req, res) => {
  const stats = siemStats()
  stats.vtQuota = quotaStatus()
  res.json(stats)
})

router.post('/seed', (_req, res) => {
  res.json(seedDemoLogs({ reset: true }))
})

router.post('/ingest', (req, res) => {
  const body = req.body || {}
  const has =
    (body.auth_logs && body.auth_logs.length) ||
    (body.dns_logs && body.dns_logs.length) ||
    (body.firewall_logs && body.firewall_logs.length) ||
    (body.proxy_logs && body.proxy_logs.length)
  if (!has) {
    return res.status(400).json({
      detail: 'Provide at least one of auth_logs, dns_logs, firewall_logs, proxy_logs',
    })
  }
  res.json(ingestLogs(body, { replace: Boolean(body.replace) }))
})

router.get('/findings', async (req, res, next) => {
  try {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)))
    // Prefer Mongo findings (source of truth); fall back to SQLite mirror
    const { listMongoFindings } = await import('../intel/triageStore.js')
    const { serializeDoc } = await import('../utils/serialize.js')
    const mongoDocs = await listMongoFindings(limit)
    if (mongoDocs.length) {
      return res.json(
        mongoDocs.map((d) =>
          serializeDoc({
            id: d._id,
            created_at: d.createdAt,
            scan_id: d.scanId,
            indicator: d.indicator,
            indicator_type: d.indicatorType,
            match_status: d.matchStatus,
            reputation: d.reputation,
            risk: d.risk,
            sql_used: d.sqlUsed,
            match_count: d.matchCount,
            match_preview: d.matchPreview,
            zoho_ticket_id: d.zohoTicketId,
            local_ticket_id: d.localTicketId,
            notes: d.notes,
            ioc_id: d.iocId,
            triage_run_id: d.triageRunId,
          }),
        ),
      )
    }
    res.json(listFindings(limit))
  } catch (err) {
    next(err)
  }
})

router.post('/scan', async (req, res, next) => {
  try {
    let indicators = req.body.indicators || null
    if ((!indicators || !indicators.length) && req.body.text) {
      indicators = indicatorsFromText(req.body.text)
    }
    const result = await runThreatScan({
      indicators,
      useOtx: req.body.useOtx !== false && req.body.use_otx !== false,
      ensureDemoLogs: req.body.ensureDemoLogs !== false && req.body.ensure_demo_logs !== false,
      createLocalTicketFlag:
        req.body.createLocalTicket !== false && req.body.create_local_ticket !== false,
    })
    res.json(result)
  } catch (err) {
    next(err)
  }
})

export function buildHealthPayload(mongoOk, ticketCount, mongoError) {
  const stats = siemStats()
  const logTotal = Object.entries(stats.counts)
    .filter(([k]) => k !== 'findings')
    .reduce((a, [, v]) => a + v, 0)
  return {
    ok: mongoOk,
    stack: 'express-node',
    dryRun: isDryRun(),
    truth: {
      siemLogs: logTotal ? 'demo_sqlite_or_ingested' : 'empty',
      siemNote:
        'Company logs are local SQLite (demo or ingested). Not a live Frigga production SIEM yet.',
      threatIntel: isDryRun() ? 'stubbed_dry_run' : config.otxApiKey ? 'real_otx_api' : 'not_configured',
      reputation: isDryRun()
        ? 'stubbed_dry_run'
        : config.virustotalApiKey
          ? 'real_virustotal_api'
          : 'not_configured',
      helpdesk: isDryRun() ? 'stubbed_dry_run' : zohoConfigured() ? 'real_zoho_desk' : 'local_queue_only',
      ticketsDb: mongoOk ? 'real_mongodb_atlas' : 'unreachable',
      pipeline: 'HIT_in_logs → VirusTotal(stub|live) → Zoho only if SUS/MAL',
    },
    integrations: {
      mongo: {
        configured: true,
        ok: mongoOk,
        ticketCount,
        error: mongoError,
        collections: ['alerts', 'iocs', 'triage_runs', 'findings', 'tickets', 'osint_reports', 'audit_logs'],
      },
      otx: { configured: Boolean(config.otxApiKey), live: !isDryRun() },
      virustotal: {
        configured: Boolean(config.virustotalApiKey),
        live: !isDryRun(),
        quota: quotaStatus(),
      },
      zoho: { configured: zohoConfigured(), live: !isDryRun(), autoCreate: config.zoho.autoCreate },
      gemini: { configured: false, skipped: true, reason: 'USE_GEMINI=false / DRY_RUN' },
    },
    siem: stats,
  }
}

export default router
