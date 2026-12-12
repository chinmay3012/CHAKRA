import net from 'net'
import { URL } from 'url'

const DOMAIN_BODY = '(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}'
const DOMAIN_RE = new RegExp(`\\b${DOMAIN_BODY}\\b`, 'gi')
const DOMAIN_FULL_RE = new RegExp(`^${DOMAIN_BODY}$`, 'i')
const IPV4_RE =
  /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g
const EMAIL_RE = /\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63})\b/g
const URL_RE = /https?:\/\/[^\s<>"'`]+/gi
const HANDLE_RE = /(?<![A-Za-z0-9._%+\-])@([A-Za-z0-9_]{2,32})\b/g
const FILE_TLDS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'pdf', 'txt', 'csv', 'json',
  'html', 'htm', 'css', 'js', 'jsx', 'ts', 'tsx', 'md', 'doc', 'docx', 'xls',
  'xlsx', 'zip', 'gz', 'tar', 'log', 'xml', 'yaml', 'yml',
])

export function extractIocs(text, reporterEmail = null) {
  const normalized = normalizeDefang(text || '')
  const reporterDomain = emailDomain(reporterEmail)
  const reporterKey = (reporterEmail || '').trim().toLowerCase()

  const emails = unique(
    [...normalized.matchAll(EMAIL_RE)].map((m) => m[1].toLowerCase()).filter((e) => e !== reporterKey),
  )

  let masked = normalized.replace(EMAIL_RE, ' ')
  const urls = [...masked.matchAll(URL_RE)].map((m) => m[0].replace(/[.,;:)>}\]"'`]+$/, ''))
  masked = masked.replace(URL_RE, ' ')

  const ips = []
  const domains = []

  for (const url of urls) {
    const host = hostFromUrl(url)
    if (!host) continue
    if (net.isIP(host)) ips.push(host)
    else domains.push(host)
  }

  for (const m of masked.matchAll(IPV4_RE)) {
    if (net.isIP(m[0])) ips.push(m[0])
  }
  domains.push(...[...masked.matchAll(DOMAIN_RE)].map((m) => m[0]))

  for (const email of emails) {
    const d = emailDomain(email)
    if (!d) continue
    if (net.isIP(d)) ips.push(d)
    else domains.push(d)
  }

  const cleanedDomains = []
  for (let domain of domains) {
    domain = cleanDomain(domain)
    if (!domain || !isDomain(domain)) continue
    if (reporterDomain && domain === reporterDomain) continue
    if (FILE_TLDS.has(domain.split('.').pop())) continue
    cleanedDomains.push(domain)
  }

  const handles = [...masked.matchAll(HANDLE_RE)].map((m) => m[1])

  return {
    domains: unique(cleanedDomains),
    ips: unique(ips),
    emails,
    handles: unique(handles),
  }
}

export function isDomain(value) {
  const candidate = cleanDomain(value)
  if (!candidate || candidate.length > 253) return false
  return DOMAIN_FULL_RE.test(candidate)
}

export function isPublicIp(value) {
  if (!net.isIP(value)) return false
  // Simple private/reserved checks for IPv4
  const parts = value.split('.').map(Number)
  if (parts.length !== 4) return true
  if (parts[0] === 10) return false
  if (parts[0] === 127) return false
  if (parts[0] === 192 && parts[1] === 168) return false
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return false
  if (parts[0] === 169 && parts[1] === 254) return false
  if (parts[0] === 0 || parts[0] >= 224) return false
  return true
}

function normalizeDefang(text) {
  return text
    .replace(/\bhxxps:\/\//gi, 'https://')
    .replace(/\bhxxp:\/\//gi, 'http://')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
}

function hostFromUrl(url) {
  try {
    const u = new URL(url)
    return (u.hostname || '').replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase() || null
  } catch {
    return null
  }
}

function emailDomain(email) {
  if (!email || !email.includes('@')) return null
  return email.split('@').pop().trim().toLowerCase().replace(/\.$/, '') || null
}

function cleanDomain(value) {
  let domain = String(value || '').trim().toLowerCase().replace(/\.$/, '')
  if (domain.startsWith('www.') && domain.split('.').length > 2) domain = domain.slice(4)
  return domain
}

function unique(items) {
  const seen = new Set()
  const out = []
  for (const item of items) {
    if (!item) continue
    const key = String(item).toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(item)
  }
  return out
}
