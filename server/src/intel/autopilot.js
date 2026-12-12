import { ingestOtxAlerts } from './alerts.js'
import { runThreatScan } from '../siem/pipeline.js'

/**
 * Autopilot: pull OTX → extract IOCs → immediately ScanX-hunt company SIEM logs
 * → VT on hits → Zoho/local ticket if SUS/MAL.
 */
export async function runOtxAutopilot({
  limit = 20,
  ensureDemoLogs = true,
  createLocalTicket = true,
} = {}) {
  const ingest = await ingestOtxAlerts({ limit })
  const indicators = ingest.indicators || []

  if (!indicators.length) {
    return {
      autopilot: true,
      ingest,
      scan: null,
      message: 'OTX ingested but no IOCs extracted — nothing to hunt.',
    }
  }

  const scan = await runThreatScan({
    indicators,
    useOtx: true,
    ensureDemoLogs,
    createLocalTicketFlag: createLocalTicket,
  })

  return {
    autopilot: true,
    ingest,
    scan,
    message:
      `OTX → ${ingest.createdCount} new alert(s), ${indicators.length} IOC(s) → ` +
      `ScanX ${scan.scanx?.matchedCount ?? 0} HIT(s), ${scan.ticketsCreated?.length ?? 0} ticket(s).`,
  }
}
