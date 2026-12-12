export function buildDorks(target) {
  const cleaned = cleanTarget(target)
  if (!cleaned) return []
  const quoted = `"${cleaned}"`
  const dorks = [
    ['Pastebin Leaks', `site:pastebin.com ${quoted}`],
    ['Rentry Pastes', `site:rentry.co ${quoted}`],
    ['GitHub', `site:github.com ${quoted}`],
    ['Login Dork', `inurl:login ${quoted}`],
    ['Telegram', `site:t.me ${quoted}`],
    ['X / Twitter', `site:x.com ${quoted}`],
    ['Reddit', `site:reddit.com ${quoted}`],
  ]
  const links = dorks.map(([label, query]) => ({
    label,
    url: `https://www.google.com/search?q=${encodeURIComponent(query)}`,
  }))
  if (cleaned.includes('.') && !cleaned.includes(' ')) {
    links.push({
      label: 'Cert Transparency',
      url: `https://crt.sh/?q=${encodeURIComponent(cleaned)}`,
    })
  }
  return links
}

function cleanTarget(target) {
  return String(target || '')
    .replace(/["']/g, ' ')
    .split(/\s+/)
    .join(' ')
    .replace(/^@/, '')
    .slice(0, 200)
    .trim()
}
