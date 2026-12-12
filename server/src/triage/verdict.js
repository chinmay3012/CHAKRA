const PHISHING_TOKENS = [
  'login', 'verify', 'billing', 'secure', 'auth', 'update', 'account',
  'signin', 'wallet', 'support', 'portal', 'confirm', 'reset', 'payroll', 'invoice',
]

const SOCIAL_SIGNALS = [
  ['impersonation', ['impersonat', 'pretending to be', 'posing as', 'fake profile', 'spoof']],
  ['financial lure', ['wire transfer', 'gift card', 'bank transfer', 'urgent payment', 'invoice', 'crypto']],
  ['executive targeting', ['cfo', 'ceo', 'executive', 'founder', 'vp finance']],
  ['credential / phishing', ['phish', 'credential', 'password', 'login portal', '2fa', 'mfa']],
  ['off-platform messaging', ['telegram', 'whatsapp', 'signal', 't.me']],
]

export function evaluateVerdict(state) {
  const osint = state.osint_results || {}
  const domainData = osint.domain
  const ipData = osint.ip
  const emailData = osint.email
  const otxData = osint.otx
  const dorks = osint.dorks || []
  const branchUsed = state.branch_used || 'DETERMINISTIC'

  let score = 0
  const findings = []

  if (domainData && typeof domainData === 'object') {
    const domain = String(domainData.domain || '').toLowerCase()
    const ageDays = domainData.ageDays
    const young = domainData.youngDomain
    const sslCount = domainData.sslCertCount
    if (young === true || (Number.isInteger(ageDays) && ageDays < 30)) {
      score += 45
      findings.push(`Newly registered domain \`${domain}\` (${ageDays} days old; < 30-day threshold) (+45).`)
    }
    const matched = PHISHING_TOKENS.filter((t) => domain.includes(t))
    if (matched.length >= 2) {
      score += 25
      findings.push(`Lookalike phishing keywords in domain \`${domain}\` (${matched.slice(0, 4).join(', ')}) (+25).`)
    } else if (matched.length === 1) {
      score += 10
      findings.push(`Suspicious lure keyword \`${matched[0]}\` in domain \`${domain}\` (+10).`)
    }
    if (sslCount === 0) {
      score += 10
      findings.push(`No Certificate Transparency history found on crt.sh for \`${domain}\` (+10).`)
    }
  }

  if (ipData && typeof ipData === 'object') {
    const ip = String(ipData.ip || '')
    if (ipData.isProxyOrHosting || ipData.isProxy || ipData.isHosting) {
      score += 30
      findings.push(`IP \`${ip}\` flagged as proxy/hosting (${ipData.isp || ipData.asn || 'unknown ASN'}) (+30).`)
    }
  }

  if (emailData && typeof emailData === 'object') {
    const emailDomain = String(emailData.domain || '')
    if (emailData.hasMx === false) {
      score += 40
      findings.push(`Email domain \`${emailDomain}\` has no MX records (+40).`)
    }
    const missing = []
    if (emailData.hasSpf === false) missing.push('SPF')
    if (emailData.hasDmarc === false) missing.push('DMARC')
    if (missing.length) {
      score += 15
      findings.push(`Email domain \`${emailDomain}\` is missing ${missing.join(' & ')} records (+15).`)
    }
    if (emailData.disposable === true) {
      score += 25
      findings.push(`Email domain \`${emailDomain}\` is a known disposable mailbox provider (+25).`)
    }
  }

  if (otxData && typeof otxData === 'object') {
    const pulseCount = otxData.pulseCount
    const indicator = String(otxData.indicator || '')
    const tags = otxData.threatTags || []
    const tagNote = tags.length ? ` [tags: ${tags.slice(0, 4).join(', ')}]` : ''
    if (Number.isInteger(pulseCount) && pulseCount >= 5) {
      score += 45
      findings.push(`AlienVault OTX lists \`${indicator}\` in ${pulseCount} threat-intel pulses${tagNote} (+45).`)
    } else if (Number.isInteger(pulseCount) && pulseCount >= 1) {
      score += 25
      findings.push(`AlienVault OTX lists \`${indicator}\` in ${pulseCount} threat-intel pulse(s)${tagNote} (+25).`)
    }
  }

  if (branchUsed === 'LLM_HYPOTHESIS') {
    const text = `${state.subject || ''} ${state.description || ''}`.toLowerCase()
    let prose = 0
    const themes = []
    for (const [label, kws] of SOCIAL_SIGNALS) {
      if (kws.some((kw) => text.includes(kw))) {
        themes.push(label)
        prose += 15
      }
    }
    prose = Math.min(prose, 45)
    if (prose > 0) {
      score += prose
      findings.push(`Social-engineering indicators detected in unstructured report (${themes.join(', ')}) (+${prose}).`)
    }
  }

  const riskScore = Math.max(0, Math.min(100, score))
  let verdict = 'CLEAN'
  let priority = 'Low'
  if (riskScore >= 65) {
    verdict = 'MALICIOUS'
    priority = 'Urgent'
  } else if (riskScore >= 30) {
    verdict = 'SUSPICIOUS'
    priority = 'High'
  }

  const primary = state.primary_indicator || 'None (unstructured report)'
  const lines = [
    '### Chakra Automated OSINT Dossier',
    '',
    `- **Verdict:** \`${verdict}\` (Risk Score: **${riskScore}/100**, Priority: **${priority}**)`,
    `- **Triage Branch:** \`${branchUsed}\``,
    `- **Primary Indicator:** \`${primary}\``,
  ]
  if (state.hypothesis) lines.push(`- **Investigative Hypothesis:** ${state.hypothesis}`)
  lines.push('', '#### Risk Signals')
  if (findings.length) findings.forEach((f) => lines.push(`- ${f}`))
  else lines.push('- No high-risk OSINT anomalies detected across queried sources.')
  lines.push('', '#### Recommended Action')
  if (verdict === 'MALICIOUS') {
    lines.push('- Assign immediately to SecOps, block indicator at mail/web gateway, and notify affected users before SLA escalation.')
  } else if (verdict === 'SUSPICIOUS') {
    lines.push(`- Review the ${dorks.length} generated OSINT pivot link(s) and verify sender/domain legitimacy with the reporter.`)
  } else {
    lines.push('- Low automated risk. Confirm context with the reporter and resolve if benign.')
  }

  return {
    risk_score: riskScore,
    verdict,
    priority,
    summary_markdown: lines.join('\n'),
  }
}
