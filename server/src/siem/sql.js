import { SIEM_TABLES } from '../db/siem.js'

const FORBIDDEN = /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|TRUNCATE)\b/i

export function validateSelectSql(sql) {
  const cleaned = String(sql || '').trim().replace(/;+\s*$/, '').trim()
  if (!cleaned) return { ok: false, reason: 'empty SQL' }
  if (cleaned.includes(';')) return { ok: false, reason: 'multiple statements are not allowed' }
  if (FORBIDDEN.test(cleaned)) return { ok: false, reason: 'only SELECT queries are allowed' }
  const upper = cleaned.toUpperCase()
  if (!(upper.startsWith('SELECT') || upper.startsWith('WITH'))) {
    return { ok: false, reason: 'query must start with SELECT or WITH' }
  }
  const lowered = cleaned.toLowerCase()
  if (!Object.keys(SIEM_TABLES).some((t) => lowered.includes(t))) {
    return { ok: false, reason: 'query must target a known SIEM table' }
  }
  return { ok: true, sql: cleaned }
}

/** Rule-based hunt only — no Gemini. Used always in DRY_RUN and as fallback. */
export function ruleBasedSql(indicator, indicatorType) {
  const esc = String(indicator).replace(/'/g, "''")
  const itype = String(indicatorType || '').toLowerCase()

  if (['ipv4', 'ipv6', 'ip'].includes(itype)) {
    return `
SELECT 'auth_logs' AS source_table, id, event_time, user_name, source_ip, dest_host, action, status
FROM auth_logs WHERE source_ip = '${esc}'
UNION ALL
SELECT 'dns_logs', id, event_time, source_ip, query_name, response_ip, action, NULL
FROM dns_logs WHERE source_ip = '${esc}' OR response_ip = '${esc}'
UNION ALL
SELECT 'firewall_logs', id, event_time, source_ip, dest_ip, CAST(dest_port AS TEXT), action, CAST(bytes AS TEXT)
FROM firewall_logs WHERE source_ip = '${esc}' OR dest_ip = '${esc}'
UNION ALL
SELECT 'proxy_logs', id, event_time, source_ip, user_name, domain, CAST(status_code AS TEXT), CAST(bytes AS TEXT)
FROM proxy_logs WHERE source_ip = '${esc}'
LIMIT 50`.trim()
  }

  if (['domain', 'hostname'].includes(itype)) {
    return `
SELECT 'dns_logs' AS source_table, id, event_time, source_ip, query_name, response_ip, action, NULL AS extra
FROM dns_logs WHERE lower(query_name) = lower('${esc}') OR lower(query_name) LIKE '%.' || lower('${esc}')
UNION ALL
SELECT 'proxy_logs', id, event_time, source_ip, user_name, domain, CAST(status_code AS TEXT), url
FROM proxy_logs WHERE lower(domain) = lower('${esc}') OR lower(url) LIKE '%' || lower('${esc}') || '%'
LIMIT 50`.trim()
  }

  return `
SELECT 'proxy_logs' AS source_table, id, event_time, source_ip, user_name, domain, url, CAST(status_code AS TEXT)
FROM proxy_logs WHERE raw LIKE '%${esc}%' OR url LIKE '%${esc}%' OR domain LIKE '%${esc}%'
UNION ALL
SELECT 'dns_logs', id, event_time, source_ip, query_name, response_ip, action, raw
FROM dns_logs WHERE raw LIKE '%${esc}%' OR query_name LIKE '%${esc}%'
UNION ALL
SELECT 'auth_logs', id, event_time, user_name, source_ip, dest_host, action, status
FROM auth_logs WHERE raw LIKE '%${esc}%' OR source_ip LIKE '%${esc}%'
LIMIT 50`.trim()
}

export function generateHuntSql(indicator, indicatorType) {
  // Intentionally never calls Gemini — dry-run safe and free-tier friendly.
  const sql = ruleBasedSql(indicator, indicatorType)
  const check = validateSelectSql(sql)
  if (!check.ok) {
    return { sql: null, source: 'rule_based', valid: false, error: check.reason, notes: [] }
  }
  return { sql: check.sql, source: 'rule_based', valid: true, error: null, notes: ['Gemini skipped (DRY_RUN / rule-based only)'] }
}
