import cors from 'cors'
import express from 'express'
import fs from 'fs'
import path from 'path'
import { fileURLToPath } from 'url'
import { config, isDryRun } from './config.js'
import { closeMongo, connectMongo, tickets } from './db/mongo.js'
import { initSiem } from './db/siem.js'
import { seedDemoLogs } from './siem/seed.js'
import { siemStats } from './siem/scanx.js'
import alertRoutes from './routes/alerts.js'
import ticketRoutes from './routes/tickets.js'
import siemRoutes, { buildHealthPayload } from './routes/siem.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const defaultPublic = path.join(__dirname, '..', 'public')
const staticDir = config.staticDir || defaultPublic

const app = express()

const corsOrigin =
  config.corsOrigins.includes('*') || config.corsOrigins.length === 0
    ? true
    : config.corsOrigins

app.use(cors({ origin: corsOrigin, credentials: true }))
app.use(express.json({ limit: '2mb' }))

app.get('/health', (_req, res) => res.json({ status: 'ok', stack: 'express-node', dryRun: isDryRun() }))

app.get('/api/health', async (_req, res) => {
  let mongoOk = false
  let ticketCount = 0
  let mongoError = null
  try {
    await tickets().estimatedDocumentCount()
    ticketCount = await tickets().countDocuments({})
    mongoOk = true
  } catch (err) {
    mongoError = `${err.name}: ${err.message}`
  }
  res.json(buildHealthPayload(mongoOk, ticketCount, mongoError))
})

app.use('/api/tickets', ticketRoutes)
app.use('/api/siem', siemRoutes)
app.use('/api/alerts', alertRoutes)

// Production / Render: serve Vite build from server/public when present
const hasStatic = fs.existsSync(path.join(staticDir, 'index.html'))
if (hasStatic) {
  app.use(express.static(staticDir, { index: false, maxAge: '1h' }))
  app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next()
    if (req.path.startsWith('/api') || req.path === '/health') return next()
    res.sendFile(path.join(staticDir, 'index.html'), (err) => {
      if (err) next(err)
    })
  })
}

app.use((err, _req, res, _next) => {
  const status = err.status || 500
  res.status(status).json({ detail: err.message || 'Internal Server Error' })
})

async function main() {
  await connectMongo()
  initSiem()
  const stats = siemStats()
  const total = Object.entries(stats.counts)
    .filter(([k]) => k !== 'findings')
    .reduce((a, [, v]) => a + v, 0)
  if (total === 0) seedDemoLogs({ reset: true })

  const server = app.listen(config.port, config.host, () => {
    console.log(
      `Chakra Express on http://${config.host}:${config.port} (DRY_RUN=${isDryRun()}, spa=${hasStatic})`,
    )
  })

  const shutdown = async () => {
    server.close()
    await closeMongo()
    process.exit(0)
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
}

main().catch((err) => {
  console.error('Failed to start:', err)
  process.exit(1)
})
