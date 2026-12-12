import Database from 'better-sqlite3'
import fs from 'fs'
import path from 'path'
import { config } from '../config.js'

export const SIEM_TABLES = {
  auth_logs: {
    columns: ['id', 'event_time', 'user_name', 'source_ip', 'dest_host', 'action', 'status', 'user_agent', 'raw'],
    purpose: 'Authentication / SSO / VPN login events',
  },
  dns_logs: {
    columns: ['id', 'event_time', 'source_ip', 'query_name', 'query_type', 'response_ip', 'action', 'raw'],
    purpose: 'DNS resolver queries and answers',
  },
  firewall_logs: {
    columns: ['id', 'event_time', 'source_ip', 'dest_ip', 'dest_port', 'protocol', 'action', 'bytes', 'raw'],
    purpose: 'Perimeter firewall allow/deny flows',
  },
  proxy_logs: {
    columns: ['id', 'event_time', 'source_ip', 'user_name', 'url', 'domain', 'status_code', 'bytes', 'raw'],
    purpose: 'HTTP/S proxy browsing and downloads',
  },
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS auth_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_time TEXT NOT NULL,
  user_name TEXT, source_ip TEXT, dest_host TEXT, action TEXT, status TEXT, user_agent TEXT, raw TEXT
);
CREATE TABLE IF NOT EXISTS dns_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_time TEXT NOT NULL,
  source_ip TEXT, query_name TEXT, query_type TEXT, response_ip TEXT, action TEXT, raw TEXT
);
CREATE TABLE IF NOT EXISTS firewall_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_time TEXT NOT NULL,
  source_ip TEXT, dest_ip TEXT, dest_port INTEGER, protocol TEXT, action TEXT, bytes INTEGER, raw TEXT
);
CREATE TABLE IF NOT EXISTS proxy_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_time TEXT NOT NULL,
  source_ip TEXT, user_name TEXT, url TEXT, domain TEXT, status_code INTEGER, bytes INTEGER, raw TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL, scan_id TEXT NOT NULL, indicator TEXT NOT NULL,
  indicator_type TEXT NOT NULL, match_status TEXT NOT NULL, reputation TEXT, risk TEXT NOT NULL,
  sql_used TEXT, match_count INTEGER DEFAULT 0, match_preview TEXT,
  zoho_ticket_id TEXT, local_ticket_id TEXT, notes TEXT
);
CREATE INDEX IF NOT EXISTS idx_auth_source_ip ON auth_logs(source_ip);
CREATE INDEX IF NOT EXISTS idx_dns_query ON dns_logs(query_name);
CREATE INDEX IF NOT EXISTS idx_dns_response_ip ON dns_logs(response_ip);
CREATE INDEX IF NOT EXISTS idx_fw_source ON firewall_logs(source_ip);
CREATE INDEX IF NOT EXISTS idx_fw_dest ON firewall_logs(dest_ip);
CREATE INDEX IF NOT EXISTS idx_proxy_domain ON proxy_logs(domain);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
`

let conn

export function siemPath() {
  const p = config.siemDbPath
  fs.mkdirSync(path.dirname(p), { recursive: true })
  return p
}

export function getSiem() {
  if (!conn) {
    const p = siemPath()
    conn = new Database(p)
    conn.pragma('journal_mode = WAL')
    conn.exec(SCHEMA)
  }
  return conn
}

export function initSiem() {
  getSiem()
  return siemPath()
}
