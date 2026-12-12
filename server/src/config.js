import dotenv from 'dotenv'
import path from 'path'
import { fileURLToPath } from 'url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(__dirname, '..')
dotenv.config({ path: path.join(root, '.env') })

function bool(v, fallback = false) {
  if (v === undefined || v === null || v === '') return fallback
  return ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase())
}

export const config = {
  port: Number(process.env.PORT || 8000),
  // 0.0.0.0 required on Render/cloud; 127.0.0.1 is fine for local-only
  host: (process.env.HOST || '0.0.0.0').trim() || '0.0.0.0',
  dryRun: bool(process.env.DRY_RUN, true),
  useGemini: bool(process.env.USE_GEMINI, false),
  mongoUri: process.env.MONGO_URI || 'mongodb://localhost:27017',
  mongoDbName: process.env.MONGO_DB_NAME || 'chakra',
  /** Directory of built React app (Render copies frontend/dist → server/public) */
  staticDir: (process.env.STATIC_DIR || '').trim(),
  otxApiKey: (process.env.OTX_API_KEY || '').trim(),
  virustotalApiKey: (process.env.VIRUSTOTAL_API_KEY || '').trim(),
  geminiApiKey: (process.env.GEMINI_API_KEY || process.env.LLM_API_KEY || '').trim(),
  vtMaxPerMinute: Number(process.env.VT_MAX_PER_MINUTE || 3),
  vtMaxPerDay: Number(process.env.VT_MAX_PER_DAY || 300),
  vtMaxPerScan: Number(process.env.VT_MAX_PER_SCAN || 3),
  zoho: {
    clientId: (process.env.ZOHO_DESK_CLIENT_ID || '').trim(),
    clientSecret: (process.env.ZOHO_DESK_CLIENT_SECRET || '').trim(),
    refreshToken: (process.env.ZOHO_DESK_REFRESH_TOKEN || '').trim(),
    orgId: (process.env.ZOHO_DESK_ORG_ID || '').trim(),
    departmentId: (process.env.ZOHO_DESK_DEPARTMENT_ID || '').trim(),
    contactId: (process.env.ZOHO_DESK_CONTACT_ID || '').trim(),
    region: (process.env.ZOHO_DESK_REGION || 'in').trim().toLowerCase(),
    autoCreate: bool(process.env.ZOHO_DESK_AUTO_CREATE, true),
  },
  siemDbPath: (process.env.SIEM_DB_PATH || '').trim() || path.join(root, 'data', 'siem.db'),
  slaEscalationSeconds: Number(process.env.SLA_ESCALATION_SECONDS || 60),
  dedupWindowMinutes: Number(process.env.DEDUP_WINDOW_MINUTES || 60),
  corsOrigins: (process.env.CORS_ORIGINS || 'http://localhost:5173')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  /** Minutes between OTX→ScanX autopilot polls (0 = off; only on-demand / API) */
  otxAutopilotMinutes: Number(process.env.OTX_AUTOPILOT_MINUTES || 0),
}

export function zohoConfigured() {
  const z = config.zoho
  return Boolean(z.clientId && z.clientSecret && z.refreshToken && z.orgId)
}

export function effectiveGeminiKey() {
  if (!config.useGemini || config.dryRun) return ''
  return config.geminiApiKey
}

/** When true, never call Gemini / VT / OTX / Zoho / public OSINT APIs. */
export function isDryRun() {
  return config.dryRun
}
