import { config, isDryRun, zohoConfigured } from '../config.js'

const ACCOUNTS = {
  com: 'https://accounts.zoho.com',
  in: 'https://accounts.zoho.in',
  eu: 'https://accounts.zoho.eu',
}
const DESK = {
  com: 'https://desk.zoho.com',
  in: 'https://desk.zoho.in',
  eu: 'https://desk.zoho.eu',
}

export async function createZohoTicket({ subject, description, priority = 'High', allowLive = false }) {
  if (isDryRun() || !allowLive) {
    return {
      skipped: false,
      created: true,
      dryRun: true,
      ticketId: `DRY-${Date.now()}`,
      ticketNumber: `DRY-${Date.now()}`,
      error: null,
    }
  }

  if (!config.zoho.autoCreate) {
    return { skipped: true, created: false, ticketId: null, ticketNumber: null, error: 'ZOHO_DESK_AUTO_CREATE disabled' }
  }
  if (!zohoConfigured()) {
    return { skipped: true, created: false, ticketId: null, ticketNumber: null, error: 'Zoho credentials not configured' }
  }

  const region = config.zoho.region
  const accounts = ACCOUNTS[region] || ACCOUNTS.com
  const desk = DESK[region] || DESK.com

  try {
    const tokenRes = await fetch(`${accounts}/oauth/v2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        refresh_token: config.zoho.refreshToken,
        client_id: config.zoho.clientId,
        client_secret: config.zoho.clientSecret,
        grant_type: 'refresh_token',
      }),
      signal: AbortSignal.timeout(15000),
    })
    const tokenJson = await tokenRes.json()
    if (!tokenRes.ok || !tokenJson.access_token) {
      return {
        skipped: false,
        created: false,
        ticketId: null,
        ticketNumber: null,
        error: `Zoho OAuth failed: ${tokenJson.error || tokenRes.status}`,
      }
    }

    const mappedPriority = ({ urgent: 'High', high: 'High', medium: 'Medium', low: 'Low' }[
      String(priority || '').toLowerCase()
    ] || 'High')

    const payload = {
      subject: String(subject).slice(0, 250),
      description: String(description).slice(0, 15000),
      priority: mappedPriority,
      channel: 'Web',
      classification: 'Incident',
      // Zoho requires a contact; nested object creates/reuses one when contactId is unset.
      contact: {
        lastName: 'Chakra Bot',
        email: 'chakra-bot@localhost.local',
      },
    }
    if (config.zoho.departmentId) payload.departmentId = config.zoho.departmentId
    if (config.zoho.contactId) {
      payload.contactId = config.zoho.contactId
      delete payload.contact
    }

    const res = await fetch(`${desk}/api/v1/tickets`, {
      method: 'POST',
      headers: {
        Authorization: `Zoho-oauthtoken ${tokenJson.access_token}`,
        orgId: config.zoho.orgId,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000),
    })
    const body = await res.json().catch(() => ({}))
    if (!res.ok) {
      return {
        skipped: false,
        created: false,
        ticketId: null,
        ticketNumber: null,
        error: `Zoho HTTP ${res.status}: ${JSON.stringify(body).slice(0, 300)}`,
      }
    }
    return {
      skipped: false,
      created: true,
      ticketId: body.id || body.ticketNumber || null,
      ticketNumber: body.ticketNumber || body.id || null,
      error: null,
      raw: body,
    }
  } catch (err) {
    return {
      skipped: false,
      created: false,
      ticketId: null,
      ticketNumber: null,
      error: `Zoho failed: ${err.name}: ${err.message}`,
    }
  }
}
