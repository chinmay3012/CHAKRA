import { getSiem, initSiem } from '../db/siem.js'

export const PLANTED_IOCS = {
  ips: ['185.220.101.4', '45.33.32.156'],
  domains: ['secure-login-verify-auth.com', 'nonexistent-vendor-xyz.invalid'],
}

function ts(now, minutesAgo) {
  return new Date(now.getTime() - minutesAgo * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z')
}

export function seedDemoLogs({ reset = true } = {}) {
  initSiem()
  const db = getSiem()
  const now = new Date()

  if (reset) {
    for (const t of ['auth_logs', 'dns_logs', 'firewall_logs', 'proxy_logs', 'findings']) {
      db.prepare(`DELETE FROM ${t}`).run()
    }
  }

  const auth = db.prepare(
    `INSERT INTO auth_logs (event_time, user_name, source_ip, dest_host, action, status, user_agent, raw)
     VALUES (@event_time, @user_name, @source_ip, @dest_host, @action, @status, @user_agent, @raw)`,
  )
  const dns = db.prepare(
    `INSERT INTO dns_logs (event_time, source_ip, query_name, query_type, response_ip, action, raw)
     VALUES (@event_time, @source_ip, @query_name, @query_type, @response_ip, @action, @raw)`,
  )
  const fw = db.prepare(
    `INSERT INTO firewall_logs (event_time, source_ip, dest_ip, dest_port, protocol, action, bytes, raw)
     VALUES (@event_time, @source_ip, @dest_ip, @dest_port, @protocol, @action, @bytes, @raw)`,
  )
  const proxy = db.prepare(
    `INSERT INTO proxy_logs (event_time, source_ip, user_name, url, domain, status_code, bytes, raw)
     VALUES (@event_time, @source_ip, @user_name, @url, @domain, @status_code, @bytes, @raw)`,
  )

  const insertMany = db.transaction(() => {
    for (const row of [
      { event_time: ts(now, 5), user_name: 'alice', source_ip: '10.10.1.22', dest_host: 'vpn.company.local', action: 'login', status: 'success', user_agent: 'OpenVPN', raw: 'normal vpn login' },
      { event_time: ts(now, 12), user_name: 'bob', source_ip: '10.10.1.41', dest_host: 'sso.company.local', action: 'login', status: 'success', user_agent: 'Chrome', raw: 'normal sso' },
      { event_time: ts(now, 18), user_name: 'admin', source_ip: '185.220.101.4', dest_host: 'sso.company.local', action: 'login', status: 'failure', user_agent: 'curl/8.0', raw: 'bruteforce from tor exit' },
      { event_time: ts(now, 19), user_name: 'admin', source_ip: '185.220.101.4', dest_host: 'sso.company.local', action: 'login', status: 'failure', user_agent: 'curl/8.0', raw: 'bruteforce from tor exit' },
      { event_time: ts(now, 20), user_name: 'admin', source_ip: '185.220.101.4', dest_host: 'sso.company.local', action: 'login', status: 'failure', user_agent: 'curl/8.0', raw: 'bruteforce from tor exit' },
      { event_time: ts(now, 40), user_name: 'finance', source_ip: '45.33.32.156', dest_host: 'vpn.company.local', action: 'login', status: 'failure', user_agent: 'Python-urllib', raw: 'anomalous datacenter login' },
      { event_time: ts(now, 55), user_name: 'carol', source_ip: '10.10.2.8', dest_host: 'vpn.company.local', action: 'logout', status: 'success', user_agent: 'OpenVPN', raw: 'normal logout' },
      { event_time: ts(now, 90), user_name: 'dave', source_ip: '10.10.3.15', dest_host: 'sso.company.local', action: 'login', status: 'success', user_agent: 'Firefox', raw: 'normal sso' },
    ]) auth.run(row)

    for (const row of [
      { event_time: ts(now, 3), source_ip: '10.10.1.22', query_name: 'www.office.com', query_type: 'A', response_ip: '13.107.6.156', action: 'allow', raw: 'benign dns' },
      { event_time: ts(now, 8), source_ip: '10.10.1.41', query_name: 'api.github.com', query_type: 'A', response_ip: '140.82.112.5', action: 'allow', raw: 'benign dns' },
      { event_time: ts(now, 15), source_ip: '10.10.2.8', query_name: 'secure-login-verify-auth.com', query_type: 'A', response_ip: '185.220.101.4', action: 'allow', raw: 'dns to phishing domain' },
      { event_time: ts(now, 16), source_ip: '10.10.2.8', query_name: 'secure-login-verify-auth.com', query_type: 'A', response_ip: '185.220.101.4', action: 'allow', raw: 'dns to phishing domain' },
      { event_time: ts(now, 25), source_ip: '10.10.3.15', query_name: 'nonexistent-vendor-xyz.invalid', query_type: 'A', response_ip: null, action: 'nxdomain', raw: 'spoofed vendor domain' },
      { event_time: ts(now, 30), source_ip: '10.10.1.22', query_name: 'update.microsoft.com', query_type: 'A', response_ip: '20.190.160.14', action: 'allow', raw: 'benign dns' },
      { event_time: ts(now, 70), source_ip: '10.10.4.2', query_name: 'cdn.cloudflare.com', query_type: 'A', response_ip: '104.16.132.229', action: 'allow', raw: 'benign dns' },
    ]) dns.run(row)

    for (const row of [
      { event_time: ts(now, 4), source_ip: '10.10.1.22', dest_ip: '13.107.6.156', dest_port: 443, protocol: 'tcp', action: 'allow', bytes: 4096, raw: 'office365' },
      { event_time: ts(now, 17), source_ip: '10.10.2.8', dest_ip: '185.220.101.4', dest_port: 443, protocol: 'tcp', action: 'allow', bytes: 8192, raw: 'outbound to tor/hosting' },
      { event_time: ts(now, 21), source_ip: '185.220.101.4', dest_ip: '10.10.1.5', dest_port: 22, protocol: 'tcp', action: 'deny', bytes: 0, raw: 'inbound ssh probe' },
      { event_time: ts(now, 35), source_ip: '45.33.32.156', dest_ip: '10.10.1.5', dest_port: 443, protocol: 'tcp', action: 'deny', bytes: 0, raw: 'inbound scan' },
      { event_time: ts(now, 50), source_ip: '10.10.3.15', dest_ip: '8.8.8.8', dest_port: 53, protocol: 'udp', action: 'allow', bytes: 128, raw: 'dns forward' },
      { event_time: ts(now, 80), source_ip: '10.10.4.2', dest_ip: '1.1.1.1', dest_port: 443, protocol: 'tcp', action: 'allow', bytes: 2048, raw: 'benign' },
    ]) fw.run(row)

    for (const row of [
      { event_time: ts(now, 6), source_ip: '10.10.1.22', user_name: 'alice', url: 'https://www.office.com/', domain: 'www.office.com', status_code: 200, bytes: 12000, raw: 'benign browse' },
      { event_time: ts(now, 14), source_ip: '10.10.2.8', user_name: 'carol', url: 'https://secure-login-verify-auth.com/portal/signin', domain: 'secure-login-verify-auth.com', status_code: 200, bytes: 54000, raw: 'phishing portal visit' },
      { event_time: ts(now, 28), source_ip: '10.10.3.15', user_name: 'dave', url: 'https://nonexistent-vendor-xyz.invalid/invoice.pdf', domain: 'nonexistent-vendor-xyz.invalid', status_code: 404, bytes: 0, raw: 'spoofed vendor invoice' },
      { event_time: ts(now, 60), source_ip: '10.10.1.41', user_name: 'bob', url: 'https://api.github.com/zen', domain: 'api.github.com', status_code: 200, bytes: 80, raw: 'benign api' },
    ]) proxy.run(row)
  })
  insertMany()

  const counts = Object.fromEntries(
    ['auth_logs', 'dns_logs', 'firewall_logs', 'proxy_logs', 'findings'].map((t) => [
      t,
      db.prepare(`SELECT COUNT(*) AS c FROM ${t}`).get().c,
    ]),
  )

  return {
    dbPath: initSiem(),
    counts,
    plantedIocs: PLANTED_IOCS,
    message: 'Demo SQL SIEM seeded with planted malicious IOCs mixed into normal traffic.',
  }
}
