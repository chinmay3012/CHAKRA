import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  Database,
  Plus,
  Radio,
  RotateCcw,
  Shield,
} from 'lucide-react'
import {
  createTicket,
  getSiemFindings,
  getTicketDetail,
  listTickets,
  patchTicket,
  resetDemo,
  retriageTicket,
} from './api/client.js'
import DossierDrawer from './components/DossierDrawer.jsx'
import FindingDialog from './components/FindingDialog.jsx'
import FindingsList from './components/FindingsList.jsx'
import ScanXPanel from './components/ScanXPanel.jsx'
import TicketForm from './components/TicketForm.jsx'
import TicketList from './components/TicketList.jsx'

const POLL_INTERVAL_MS = 4000

export default function App() {
  const [tickets, setTickets] = useState([])
  const [findings, setFindings] = useState([])
  const [findingsLoading, setFindingsLoading] = useState(false)
  const [selectedFinding, setSelectedFinding] = useState(null)
  const [selectedId, setSelectedId] = useState(null)
  const [selectedDetail, setSelectedDetail] = useState(null)
  const [verdictFilter, setVerdictFilter] = useState('ALL')
  const [searchQuery, setSearchQuery] = useState('')
  const [modalOpen, setModalOpen] = useState(false)
  const [scanxOpen, setScanxOpen] = useState(false)
  const [loadingList, setLoadingList] = useState(true)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [actionBusy, setActionBusy] = useState(null)
  const [triaging, setTriaging] = useState(null)
  const [apiError, setApiError] = useState('')
  const [toast, setToast] = useState(null)

  const selectedIdRef = useRef(selectedId)
  selectedIdRef.current = selectedId

  const showToast = useCallback((message, tone = 'info') => {
    setToast({ message, tone })
  }, [])

  useEffect(() => {
    if (!toast) return undefined
    const id = setTimeout(() => setToast(null), 4000)
    return () => clearTimeout(id)
  }, [toast])

  const fetchFindings = useCallback(async ({ silent = false } = {}) => {
    if (!silent) setFindingsLoading(true)
    try {
      const data = await getSiemFindings(40)
      setFindings(Array.isArray(data) ? data : [])
    } catch {
      // Keep last good findings; ScanX panel can still surface SIEM errors
    } finally {
      if (!silent) setFindingsLoading(false)
    }
  }, [])

  const fetchTickets = useCallback(async ({ silent = false } = {}) => {
    if (!silent) setLoadingList(true)
    try {
      const data = await listTickets()
      setTickets(data)
      setApiError('')
      setSelectedId((prev) => {
        if (prev && data.some((item) => item._id === prev)) return prev
        return null
      })
    } catch (err) {
      setApiError(err?.message || 'Unable to reach Chakra API at http://localhost:8000/api')
    } finally {
      if (!silent) setLoadingList(false)
    }
  }, [])

  const fetchDetail = useCallback(async (ticketId, { silent = false } = {}) => {
    if (!ticketId) {
      setSelectedDetail(null)
      return
    }
    if (!silent) setLoadingDetail(true)
    try {
      const data = await getTicketDetail(ticketId)
      if (selectedIdRef.current === ticketId) {
        setSelectedDetail(data)
      }
    } catch {
      if (!silent) setSelectedDetail(null)
    } finally {
      if (!silent) setLoadingDetail(false)
    }
  }, [])

  useEffect(() => {
    fetchTickets()
    fetchFindings()
    const timer = setInterval(() => {
      fetchTickets({ silent: true })
      fetchFindings({ silent: true })
      if (selectedIdRef.current) {
        fetchDetail(selectedIdRef.current, { silent: true })
      }
    }, POLL_INTERVAL_MS)
    return () => clearInterval(timer)
  }, [fetchTickets, fetchFindings, fetchDetail])

  useEffect(() => {
    if (selectedId) {
      fetchDetail(selectedId)
    } else {
      setSelectedDetail(null)
    }
  }, [selectedId, fetchDetail])

  const handleCreateTicket = async (payload) => {
    setTriaging({ subject: payload.subject })
    try {
      const res = await createTicket(payload)
      await fetchTickets({ silent: true })
      if (res?.ticket?._id) {
        setSelectedId(res.ticket._id)
        await fetchDetail(res.ticket._id)
      }
      if (res?.deduplicated) {
        showToast(
          `Deduplicated into ${res.ticket.ticketNumber} (x${res.ticket.occurrenceCount} merged).`,
          'info',
        )
      } else {
        showToast(
          `Triaged ${res.ticket.ticketNumber} → ${res.ticket.verdict} (Risk ${res.ticket.riskScore}/100).`,
          'info',
        )
      }
    } catch (err) {
      showToast(err?.message || 'Failed to triage ticket.', 'error')
      throw err
    } finally {
      setTriaging(null)
    }
  }

  const handleAssign = async (ticketId) => {
    setActionBusy('assign')
    try {
      await patchTicket(ticketId, { assignee: 'secops-analyst@company.com' })
      await Promise.all([fetchTickets({ silent: true }), fetchDetail(ticketId, { silent: true })])
      showToast('Ticket assigned — SLA auto-escalation paused.', 'info')
    } catch (err) {
      showToast(err?.message || 'Failed to assign ticket.', 'error')
    } finally {
      setActionBusy(null)
    }
  }

  const handleRetriage = async (ticketId) => {
    const existing = tickets.find((t) => t._id === ticketId)
    setActionBusy('retriage')
    setTriaging({
      ticketId,
      ticketNumber: existing?.ticketNumber,
      subject: existing?.subject,
    })
    try {
      const data = await retriageTicket(ticketId)
      setSelectedDetail(data)
      await fetchTickets({ silent: true })
      showToast(`Re-triaged ${data.ticket.ticketNumber} → ${data.ticket.verdict}.`, 'info')
    } catch (err) {
      showToast(err?.message || 'Failed to re-triage ticket.', 'error')
    } finally {
      setTriaging(null)
      setActionBusy(null)
    }
  }

  const handleResolve = async (ticketId) => {
    setActionBusy('resolve')
    try {
      await patchTicket(ticketId, { status: 'RESOLVED' })
      await Promise.all([fetchTickets({ silent: true }), fetchDetail(ticketId, { silent: true })])
      showToast('Ticket marked RESOLVED.', 'info')
    } catch (err) {
      showToast(err?.message || 'Failed to resolve ticket.', 'error')
    } finally {
      setActionBusy(null)
    }
  }

  const handleReset = async () => {
    setActionBusy('reset')
    try {
      await resetDemo()
      setTickets([])
      setFindings([])
      setSelectedFinding(null)
      setSelectedId(null)
      setSelectedDetail(null)
      setTriaging(null)
      showToast('Workspace reset — all demo collections cleared.', 'info')
      await fetchFindings({ silent: true })
    } catch (err) {
      showToast(err?.message || 'Failed to reset demo.', 'error')
    } finally {
      setActionBusy(null)
    }
  }

  const handleSelectFinding = (finding) => {
    setSelectedFinding(finding)
    if (finding?.local_ticket_id) {
      const match = tickets.find(
        (t) =>
          t._id === finding.local_ticket_id ||
          t.ticketNumber === finding.local_ticket_id ||
          String(t._id) === String(finding.local_ticket_id),
      )
      if (match) setSelectedId(match._id)
    }
  }

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-zinc-950 text-zinc-100">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-zinc-700 bg-zinc-950 text-zinc-100">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-extrabold tracking-tight text-zinc-100">CHAKRA</h1>
              <span className="inline-flex items-center gap-1 rounded-full border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[10px] font-medium text-zinc-400">
                <Radio className="h-2.5 w-2.5 text-emerald-400" />
                Live · 4s
              </span>
            </div>
            <p className="text-[11px] text-zinc-400">Threat hunt · SIEM findings · Zoho tickets</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setScanxOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-zinc-500 hover:bg-zinc-800"
          >
            <Database className="h-3.5 w-3.5 text-zinc-400" />
            ScanX SIEM
          </button>

          <button
            type="button"
            onClick={() => setModalOpen(true)}
            disabled={Boolean(triaging)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-100 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-white disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            New Ticket
          </button>

          <button
            type="button"
            disabled={actionBusy === 'reset' || Boolean(triaging)}
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-zinc-500 hover:bg-zinc-800 disabled:opacity-50"
            title="Clear all tickets, reports, and audit logs"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset
          </button>
        </div>
      </header>

      {apiError && (
        <div className="border-b border-red-500/40 bg-red-500/10 px-4 py-2 text-xs text-red-200">
          Backend connection error: {apiError}. Ensure Express is running on{' '}
          <span className="font-mono">http://localhost:8000</span>.
        </div>
      )}

      {toast && (
        <div
          className={`border-b px-4 py-2 text-xs font-medium ${
            toast.tone === 'error'
              ? 'border-red-500/40 bg-red-500/10 text-red-200'
              : 'border-zinc-800 bg-zinc-900 text-zinc-200'
          }`}
        >
          {toast.message}
        </div>
      )}

      <main className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-12">
        <div className="min-h-0 lg:col-span-4">
          <FindingsList
            findings={findings}
            loading={findingsLoading}
            onSelectFinding={handleSelectFinding}
            onOpenScanX={() => setScanxOpen(true)}
          />
        </div>

        <div className="min-h-0 lg:col-span-8">
          {selectedId || loadingDetail ? (
            <DossierDrawer
              detail={selectedDetail}
              loading={loadingDetail}
              actionBusy={actionBusy}
              onAssign={handleAssign}
              onRetriage={handleRetriage}
              onResolve={handleResolve}
              onBack={() => {
                setSelectedId(null)
                setSelectedDetail(null)
              }}
            />
          ) : (
            <TicketList
              tickets={tickets}
              selectedId={selectedId}
              onSelect={setSelectedId}
              verdictFilter={verdictFilter}
              onVerdictFilterChange={setVerdictFilter}
              searchQuery={searchQuery}
              onSearchQueryChange={setSearchQuery}
              loading={loadingList}
              triaging={triaging}
              zohoFindings={findings}
              onSelectZohoFinding={handleSelectFinding}
            />
          )}
        </div>
      </main>

      <TicketForm
        isOpen={modalOpen}
        onClose={() => setModalOpen(false)}
        onSubmit={handleCreateTicket}
      />

      <FindingDialog finding={selectedFinding} onClose={() => setSelectedFinding(null)} />

      <ScanXPanel
        open={scanxOpen}
        onClose={() => setScanxOpen(false)}
        onTicketsChanged={() => {
          fetchTickets({ silent: true })
          fetchFindings({ silent: true })
        }}
      />
    </div>
  )
}
