/**
 * Step-by-step credibility checks.
 * Never calls Gemini, VirusTotal, OTX, Zoho, WHOIS, or ip-api.
 */
process.env.DRY_RUN = 'true'
process.env.USE_GEMINI = 'false'

import assert from 'assert'

const steps = []
function ok(name, detail) {
  steps.push({ step: name, ok: true, detail })
  console.log(`✔ ${name}: ${detail}`)
}
function fail(name, err) {
  steps.push({ step: name, ok: false, detail: String(err?.stack || err) })
  console.error(`✘ ${name}:`, err)
}

async function main() {
  const { config, isDryRun } = await import('../src/config.js')
  // Force dry-run even if .env was wrong
  config.dryRun = true
  config.useGemini = false

  console.log('\n=== Chakra Express dry-run ===')
  console.log(`DRY_RUN=${isDryRun()} USE_GEMINI=${config.useGemini}\n`)

  try {
    const { extractIocs } = await import('../src/osint/extractor.js')
    const iocs = extractIocs(
      'Phishing at https://secure-login-verify-auth.com/portal from 185.220.101.4 contact bad@mailinator.com',
      'analyst@frigga.local',
    )
    assert(iocs.domains.includes('secure-login-verify-auth.com'))
    assert(iocs.ips.includes('185.220.101.4'))
    assert(iocs.emails.includes('bad@mailinator.com'))
    ok('1 extractor', `domains=${iocs.domains.length} ips=${iocs.ips.length} emails=${iocs.emails.length}`)
  } catch (e) {
    fail('1 extractor', e)
  }

  try {
    const { evaluateVerdict } = await import('../src/triage/verdict.js')
    const scored = evaluateVerdict({
      subject: 'phish',
      description: 'secure-login-verify-auth.com',
      primary_indicator: 'secure-login-verify-auth.com',
      branch_used: 'DETERMINISTIC',
      osint_results: {
        domain: {
          domain: 'secure-login-verify-auth.com',
          ageDays: 5,
          youngDomain: true,
          sslCertCount: 0,
        },
        otx: { indicator: 'secure-login-verify-auth.com', pulseCount: 8, threatTags: ['phishing'] },
        dorks: [],
      },
    })
    assert(scored.risk_score >= 65)
    assert(scored.verdict === 'MALICIOUS')
    ok('2 verdict', `${scored.verdict} risk=${scored.risk_score}`)
  } catch (e) {
    fail('2 verdict', e)
  }

  try {
    const { seedDemoLogs } = await import('../src/siem/seed.js')
    const { runScanx } = await import('../src/siem/scanx.js')
    const seeded = seedDemoLogs({ reset: true })
    assert(seeded.counts.auth_logs > 0)
    const scan = runScanx([
      { value: '185.220.101.4', type: 'IPv4' },
      { value: '203.0.113.50', type: 'IPv4' },
    ])
    assert.equal(scan.matchedCount, 1)
    assert.equal(scan.unmatchedCount, 1)
    ok('3 siem+scanx', `HIT=${scan.matched[0].indicator} MISS=${scan.unmatched[0].indicator}`)
  } catch (e) {
    fail('3 siem+scanx', e)
  }

  try {
    const { lookupReputation } = await import('../src/reputation/virustotal.js')
    const rep = await lookupReputation('185.220.101.4', 'IPv4', { allowLive: false })
    assert.equal(rep.provider, 'dry_run_stub')
    assert.equal(rep.verdict, 'MALICIOUS')
    ok('4 vt-stub', `${rep.verdict} via ${rep.provider}`)
  } catch (e) {
    fail('4 vt-stub', e)
  }

  try {
    const { createZohoTicket } = await import('../src/helpdesk/zoho.js')
    const z = await createZohoTicket({
      subject: 'dry-run',
      description: 'probe',
      allowLive: false,
    })
    assert.equal(z.dryRun, true)
    assert(z.created)
    ok('5 zoho-stub', `ticketId=${z.ticketId}`)
  } catch (e) {
    fail('5 zoho-stub', e)
  }

  try {
    const { connectMongo, closeMongo } = await import('../src/db/mongo.js')
    await connectMongo()
    const { runThreatScan } = await import('../src/siem/pipeline.js')
    const result = await runThreatScan({
      indicators: [
        { value: '185.220.101.4', type: 'IPv4' },
        { value: '203.0.113.50', type: 'IPv4' },
      ],
      useOtx: false,
      ensureDemoLogs: true,
      createLocalTicketFlag: true,
    })
    assert.equal(result.dryRun, true)
    assert.equal(result.scanx.matchedCount, 1)
    assert.equal(result.vtLookupsThisScan, 1)
    assert(result.ticketsCreated.length >= 1)
    const hit = result.findings.find((f) => f.indicator === '185.220.101.4')
    assert.equal(hit.match_status, 'HIT_BAD_REPUTATION')
    const miss = result.findings.find((f) => f.indicator === '203.0.113.50')
    assert.equal(miss.match_status, 'MISS_NOT_IN_SIEM')
    ok(
      '6 pipeline',
      `tickets=${result.ticketsCreated.length} dryRun=${result.dryRun} zoho=${hit.zoho_ticket_id}`,
    )
    await closeMongo()
  } catch (e) {
    fail('6 pipeline', e)
  }

  const failed = steps.filter((s) => !s.ok)
  console.log(`\n=== Result: ${steps.length - failed.length}/${steps.length} passed ===\n`)
  if (failed.length) process.exitCode = 1
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
