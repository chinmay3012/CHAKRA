import { getSiem, initSiem } from '../db/siem.js'
import { generateHuntSql, ruleBasedSql, validateSelectSql } from './sql.js'

function executeSelect(sql) {
  const check = validateSelectSql(sql)
  if (!check.ok) return { matches: [], error: check.reason }
  try {
    const rows = getSiem().prepare(check.sql).all()
    return { matches: rows, error: null }
  } catch (err) {
    return { matches: [], error: `SQL execution failed: ${err.name}: ${err.message}` }
  }
}

export function runScanx(indicators) {
  initSiem()
  const results = []

  for (const item of indicators) {
    const value = String(item.value || '').trim()
    const itype = String(item.type || 'auto').trim()
    if (!value) continue

    const generated = generateHuntSql(value, itype)
    const entry = {
      indicator: value,
      indicatorType: itype,
      sql: generated.sql,
      sqlSource: generated.source,
      sqlNotes: [...(generated.notes || [])],
      matched: false,
      matchCount: 0,
      matches: [],
      error: generated.error,
    }

    if (!generated.valid || !generated.sql) {
      results.push(entry)
      continue
    }

    let { matches, error } = executeSelect(generated.sql)
    let usedSql = generated.sql
    let source = generated.source

    if (error || !matches.length) {
      const fallbackSql = ruleBasedSql(value, itype)
      const fb = executeSelect(fallbackSql)
      if (!fb.error && (fb.matches.length || error)) {
        entry.sqlNotes.push(
          error
            ? `Primary SQL failed (${error}); used rule-based hunt.`
            : 'Primary SQL returned 0 rows; used broader rule-based hunt.',
        )
        matches = fb.matches
        error = null
        usedSql = fallbackSql
        source = 'rule_based_fallback'
      } else if (error) {
        entry.error = error
        results.push(entry)
        continue
      }
    }

    entry.matched = matches.length > 0
    entry.matchCount = matches.length
    entry.matches = matches.slice(0, 20)
    entry.sql = usedSql
    entry.sqlSource = source
    entry.error = error
    results.push(entry)
  }

  const matched = results.filter((r) => r.matched)
  const unmatched = results.filter((r) => !r.matched)
  return {
    scanned: results.length,
    matchedCount: matched.length,
    unmatchedCount: unmatched.length,
    results,
    matched,
    unmatched,
  }
}

export function persistFinding(finding) {
  initSiem()
  const preview =
    typeof finding.match_preview === 'string'
      ? finding.match_preview
      : JSON.stringify(finding.match_preview || []).slice(0, 4000)
  const info = getSiem()
    .prepare(
      `INSERT INTO findings (
        created_at, scan_id, indicator, indicator_type, match_status,
        reputation, risk, sql_used, match_count, match_preview,
        zoho_ticket_id, local_ticket_id, notes
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      finding.created_at,
      finding.scan_id,
      finding.indicator,
      finding.indicator_type,
      finding.match_status,
      finding.reputation ?? null,
      finding.risk,
      finding.sql_used ?? null,
      Number(finding.match_count || 0),
      preview,
      finding.zoho_ticket_id ?? null,
      finding.local_ticket_id ?? null,
      finding.notes ?? null,
    )
  return Number(info.lastInsertRowid)
}

export function listFindings(limit = 50) {
  initSiem()
  return getSiem()
    .prepare(
      `SELECT id, created_at, scan_id, indicator, indicator_type, match_status,
              reputation, risk, sql_used, match_count, match_preview,
              zoho_ticket_id, local_ticket_id, notes
       FROM findings ORDER BY id DESC LIMIT ?`,
    )
    .all(limit)
}

export function siemStats() {
  initSiem()
  const db = getSiem()
  const counts = Object.fromEntries(
    ['auth_logs', 'dns_logs', 'firewall_logs', 'proxy_logs', 'findings'].map((t) => [
      t,
      db.prepare(`SELECT COUNT(*) AS c FROM ${t}`).get().c,
    ]),
  )
  const recentEvents = db
    .prepare(
      `SELECT 'auth_logs' AS table_name, event_time, source_ip, raw FROM auth_logs
       UNION ALL SELECT 'dns_logs', event_time, source_ip, raw FROM dns_logs
       UNION ALL SELECT 'firewall_logs', event_time, source_ip, raw FROM firewall_logs
       UNION ALL SELECT 'proxy_logs', event_time, source_ip, raw FROM proxy_logs
       ORDER BY event_time DESC LIMIT 15`,
    )
    .all()
  return { counts, recentEvents }
}
