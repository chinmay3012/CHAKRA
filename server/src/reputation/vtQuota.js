import fs from 'fs'
import path from 'path'
import { config } from '../config.js'

function quotaPath() {
  const dir = path.dirname(config.siemDbPath)
  fs.mkdirSync(dir, { recursive: true })
  return path.join(dir, 'vt_quota.json')
}

function today() {
  return new Date().toISOString().slice(0, 10)
}

function load(p) {
  if (!fs.existsSync(p)) {
    return { day: today(), daily_count: 0, minute_window_start: 0, minute_count: 0 }
  }
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8'))
  } catch {
    return { day: today(), daily_count: 0, minute_window_start: 0, minute_count: 0 }
  }
}

function save(p, data) {
  fs.writeFileSync(p, JSON.stringify(data, null, 2))
}

export function quotaStatus() {
  const p = quotaPath()
  let data = load(p)
  if (data.day !== today()) {
    data = { day: today(), daily_count: 0, minute_window_start: 0, minute_count: 0 }
    save(p, data)
  }
  const now = Date.now() / 1000
  let minuteCount = Number(data.minute_count || 0)
  let windowStart = Number(data.minute_window_start || 0)
  if (now - windowStart >= 60) {
    minuteCount = 0
    windowStart = now
  }
  const daily = Number(data.daily_count || 0)
  return {
    day: data.day,
    dailyCount: daily,
    dailyLimit: config.vtMaxPerDay,
    dailyRemaining: Math.max(0, config.vtMaxPerDay - daily),
    minuteCount,
    minuteLimit: config.vtMaxPerMinute,
    minuteRemaining: Math.max(0, config.vtMaxPerMinute - minuteCount),
    maxPerScan: config.vtMaxPerScan,
  }
}

export function acquireVtSlot({ wait = false } = {}) {
  const p = quotaPath()
  // wait=true would sleep; dry-run and Express prefer skip over blocking
  const data = load(p)
  const day = today()
  if (data.day !== day) {
    Object.assign(data, { day, daily_count: 0, minute_window_start: 0, minute_count: 0 })
  }
  const daily = Number(data.daily_count || 0)
  if (daily >= config.vtMaxPerDay) {
    save(p, data)
    return { allowed: false, reason: `VirusTotal daily quota reached (${daily}/${config.vtMaxPerDay}).` }
  }
  const now = Date.now() / 1000
  let windowStart = Number(data.minute_window_start || 0)
  let minuteCount = Number(data.minute_count || 0)
  if (now - windowStart >= 60 || windowStart <= 0) {
    windowStart = now
    minuteCount = 0
  }
  if (minuteCount < config.vtMaxPerMinute) {
    data.minute_window_start = windowStart
    data.minute_count = minuteCount + 1
    data.daily_count = daily + 1
    data.day = day
    save(p, data)
    return { allowed: true, reason: 'ok' }
  }
  save(p, data)
  if (!wait) {
    return {
      allowed: false,
      reason: `VirusTotal per-minute limit reached (${config.vtMaxPerMinute}/min).`,
    }
  }
  return { allowed: false, reason: 'per-minute limit' }
}
