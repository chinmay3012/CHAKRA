import cors from 'cors'
import express from 'express'
import { config, isDryRun } from './config.js'
import { closeMongo, connectMongo, tickets } from './db/mongo.js'
import { initSiem } from './db/siem.js'
import { seedDemoLogs } from './siem/seed.js'
import { siemStats } from './siem/scanx.js'
import alertRoutes from './routes/alerts.js'
import ticketRoutes from './routes/tickets.js'
import siemRoutes, { buildHealthPayload } from './routes/siem.js'

const app = express()
app.use(cors({ origin: config.corsOrigins, credentials: true }))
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

  const server = app.listen(config.port, '127.0.0.1', () => {
    console.log(
      `Chakra Express API on http://127.0.0.1:${config.port} (DRY_RUN=${isDryRun()})`,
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
