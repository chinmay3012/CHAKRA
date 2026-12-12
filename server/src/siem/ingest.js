import { SIEM_TABLES, getSiem, initSiem } from '../db/siem.js'

const INSERTS = {
  auth_logs: {
    sql: `INSERT INTO auth_logs (event_time, user_name, source_ip, dest_host, action, status, user_agent, raw)
          VALUES (@event_time, @user_name, @source_ip, @dest_host, @action, @status, @user_agent, @raw)`,
    cols: ['event_time', 'user_name', 'source_ip', 'dest_host', 'action', 'status', 'user_agent', 'raw'],
  },
  dns_logs: {
    sql: `INSERT INTO dns_logs (event_time, source_ip, query_name, query_type, response_ip, action, raw)
          VALUES (@event_time, @source_ip, @query_name, @query_type, @response_ip, @action, @raw)`,
    cols: ['event_time', 'source_ip', 'query_name', 'query_type', 'response_ip', 'action', 'raw'],
  },
  firewall_logs: {
    sql: `INSERT INTO firewall_logs (event_time, source_ip, dest_ip, dest_port, protocol, action, bytes, raw)
          VALUES (@event_time, @source_ip, @dest_ip, @dest_port, @protocol, @action, @bytes, @raw)`,
    cols: ['event_time', 'source_ip', 'dest_ip', 'dest_port', 'protocol', 'action', 'bytes', 'raw'],
  },
  proxy_logs: {
    sql: `INSERT INTO proxy_logs (event_time, source_ip, user_name, url, domain, status_code, bytes, raw)
          VALUES (@event_time, @source_ip, @user_name, @url, @domain, @status_code, @bytes, @raw)`,
    cols: ['event_time', 'source_ip', 'user_name', 'url', 'domain', 'status_code', 'bytes', 'raw'],
  },
}

export function ingestLogs(payload, { replace = false } = {}) {
  initSiem()
  const db = getSiem()
  const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')
  const inserted = {}
  const errors = []

  const run = db.transaction(() => {
    if (replace) {
      for (const t of ['auth_logs', 'dns_logs', 'firewall_logs', 'proxy_logs']) {
        db.prepare(`DELETE FROM ${t}`).run()
      }
    }
    for (const [table, meta] of Object.entries(INSERTS)) {
      const rows = payload[table] || []
      if (!Array.isArray(rows)) {
        errors.push(`${table}: expected a list`)
        inserted[table] = 0
        continue
      }
      const stmt = db.prepare(meta.sql)
      let n = 0
      for (let i = 0; i < rows.length; i++) {
        const row = rows[i]
        if (!row || typeof row !== 'object') {
          errors.push(`${table}[${i}]: expected object`)
          continue
        }
        const bound = {}
        for (const col of meta.cols) {
          let val = row[col]
          if (col === 'event_time' && !val) val = now
          if (col === 'raw' && val == null) val = JSON.stringify(row)
          bound[col] = val ?? null
        }
        stmt.run(bound)
        n += 1
      }
      inserted[table] = n
    }
  })
  run()

  return {
    ok: errors.length === 0,
    replace,
    inserted,
    totalInserted: Object.values(inserted).reduce((a, b) => a + b, 0),
    errors: errors.slice(0, 20),
    schema: Object.fromEntries(Object.entries(SIEM_TABLES).map(([k, v]) => [k, v.columns])),
    message: 'Logs ingested into SQL SIEM.',
  }
}
