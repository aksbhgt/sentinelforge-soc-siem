import { useCallback, useEffect, useState } from 'react'
import {
  Activity, AlertTriangle, Bell, Shield, LayoutDashboard,
  Search, RefreshCw, Plus, Clock3, Server, FileText,
  ChevronRight, ShieldAlert, CircleDot
} from 'lucide-react'
import { lazy, Suspense } from 'react'

const EventChart = lazy(() => import('./EventChart'))
import './App.css'

const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'

type Stats = {
  totals: { events: number; alerts: number; incidents: number }
  alerts_by_severity: Record<string, number>
  alerts_by_status: Record<string, number>
  events_by_provider: Record<string, number>
  top_event_ids: Record<string, number>
}

type Event = {
  id: number; timestamp: string; event_id: number
  provider: string; computer: string; username: string
  process_name: string; command_line: string; severity: string
}

type Alert = {
  id: number; title: string; description: string
  severity: string; status: string; mitre_technique: string
  source_event_type: number; created_at: string
}

type Incident = {
  id: number; title: string; description: string
  severity: string; status: string; analyst_notes: string
  created_at: string; updated_at: string
}

type Page = 'overview' | 'events' | 'alerts' | 'incidents'

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...options?.headers },
  })
  if (!response.ok) {
    const body = await response.json().catch(() => ({}))
    throw new Error(body.detail || `API error ${response.status}`)
  }
  return response.json()
}

function formatDate(value?: string) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

function Severity({ value }: { value?: string }) {
  const severity = (value || 'unknown').toLowerCase()
  return <span className={`severity ${severity}`}>{severity}</span>
}

function App() {
  const [page, setPage] = useState<Page>('overview')
  const [stats, setStats] = useState<Stats | null>(null)
  const [events, setEvents] = useState<Event[]>([])
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [eventSearch, setEventSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [connected, setConnected] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState({
    title: '', description: '', severity: 'medium', analyst_notes: '',
  })

  const loadData = useCallback(async (quiet = false) => {
    if (quiet) setRefreshing(true)
    else setLoading(true)
    try {
      const [health, summary, eventData, alertData, incidentData] =
        await Promise.all([
          request<{ status: string }>('/api/health'),
          request<Stats>('/api/stats'),
          request<{ items: Event[] }>(`/api/events?limit=50${eventSearch ? `&search=${encodeURIComponent(eventSearch)}` : ''}`),
          request<{ items: Alert[] }>('/api/alerts?limit=50'),
          request<{ items: Incident[] }>('/api/incidents?limit=50'),
        ])
      setConnected(health.status === 'healthy')
      setStats(summary)
      setEvents(eventData.items)
      setAlerts(alertData.items)
      setIncidents(incidentData.items)
      setError('')
    } catch (err) {
      setConnected(false)
      setError(err instanceof Error ? err.message : 'Unable to connect to the API')
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }, [eventSearch])

  useEffect(() => {
  const initialTimer = window.setTimeout(() => {
    void loadData()
  }, 0)

  const refreshTimer = window.setInterval(() => {
    void loadData(true)
  }, 30000)

  return () => {
    window.clearTimeout(initialTimer)
    window.clearInterval(refreshTimer)
  }
}, [loadData])

  async function createIncident(e: React.FormEvent) {
    e.preventDefault()
    try {
      await request('/api/incidents', {
        method: 'POST', body: JSON.stringify(form),
      })
      setForm({ title: '', description: '', severity: 'medium', analyst_notes: '' })
      setShowCreate(false)
      await loadData(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create incident')
    }
  }

  async function updateIncident(id: number, status: string) {
    try {
      await request(`/api/incidents/${id}`, {
        method: 'PATCH', body: JSON.stringify({ status }),
      })
      await loadData(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update incident')
    }
  }

  const nav = [
    { id: 'overview' as Page, label: 'Overview', icon: LayoutDashboard },
    { id: 'events' as Page, label: 'Event explorer', icon: Activity },
    { id: 'alerts' as Page, label: 'Detection alerts', icon: ShieldAlert },
    { id: 'incidents' as Page, label: 'Incidents', icon: FileText },
  ]

  const chartData = stats
    ? Object.entries(stats.top_event_ids).map(([id, count]) => ({
        event: `ID ${id}`, count,
      }))
    : []

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Shield size={23} /></div>
          <div><strong>SentinelForge</strong><small>SECURITY OPERATIONS</small></div>
        </div>

        <div className="side-label">WORKSPACE</div>
        <nav>
          {nav.map(item => {
            const Icon = item.icon
            return (
              <button key={item.id}
                className={`nav-item ${page === item.id ? 'active' : ''}`}
                onClick={() => setPage(item.id)}>
                <Icon size={18} />
                <span>{item.label}</span>
                {page === item.id && <ChevronRight size={15} />}
              </button>
            )
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-card">
            <div className="system-heading"><Server size={15} /> SYSTEM STATUS</div>
            <div className="system-state">
              <span className={`status-dot ${connected ? 'online' : 'offline'}`} />
              {connected ? 'API operational' : 'API disconnected'}
            </div>
            <small>Local SIEM environment</small>
          </div>
          <div className="version">SENTINELFORGE · HOME LAB</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">Security Operations <span>/</span> <b>{nav.find(n => n.id === page)?.label}</b></div>
          <div className="top-actions">
            <span className="live-indicator"><i /> LIVE MONITORING</span>
            <button className="icon-button" onClick={() => loadData(true)} title="Refresh data">
              <RefreshCw size={17} className={refreshing ? 'spin' : ''} />
            </button>
            <div className="avatar">SF</div>
          </div>
        </header>

        <div className="content">
          <div className="page-heading">
            <div>
              <div className="eyebrow">SECURITY OPERATIONS CENTER</div>
              <h1>{page === 'overview' ? 'Security overview' : nav.find(n => n.id === page)?.label}</h1>
              <p>{page === 'overview'
                ? 'Monitor telemetry, detections and incident response.'
                : `Review and manage ${page === 'events' ? 'security telemetry' : page === 'alerts' ? 'detection results' : 'security incidents'}.`}
              </p>
            </div>
            {page === 'incidents' && (
              <button className="primary-button" onClick={() => setShowCreate(true)}>
                <Plus size={17} /> Create incident
              </button>
            )}
          </div>

          {error && <div className="error-banner"><AlertTriangle size={17} /> {error}
            <button onClick={() => setError('')}>Dismiss</button></div>}

          {loading && !stats ? (
            <div className="loading-state"><RefreshCw className="spin" /> Loading SIEM data…</div>
          ) : (
            <>
              {page === 'overview' && (
                <>
                  <section className="metric-grid">
                    <Metric icon={<Activity />} label="Total events" value={stats?.totals.events} note="Ingested telemetry" />
                    <Metric icon={<ShieldAlert />} label="Detection alerts" value={stats?.totals.alerts} note="Generated by detection rules" />
                    <Metric icon={<FileText />} label="Incidents" value={stats?.totals.incidents} note="Tracked investigations" />
                    <Metric icon={<Bell />} label="Open alerts" value={stats?.alerts_by_status.open || 0} note="Awaiting investigation" />
                  </section>

                  <section className="dashboard-grid">
                    <div className="panel chart-panel">
                      <div className="panel-heading">
                        <div><h2>Event distribution</h2><p>Most common Windows event IDs</p></div>
                        <span className="panel-tag">TOP 15</span>
                      </div>
                      <div className="chart-wrap">
                        <Suspense fallback={<div className="loading-state">Loading chart…</div>}>
                          <EventChart data={chartData} />
                        </Suspense>
                      </div>
                    </div>

                    <div className="panel severity-panel">
                      <div className="panel-heading"><div><h2>Alert severity</h2><p>Detection breakdown</p></div></div>
                      {['critical', 'high', 'medium', 'low'].map(level => {
                        const count = stats?.alerts_by_severity[level] || 0
                        const total = stats?.totals.alerts || 0
                        return <div className="severity-row" key={level}>
                          <div><Severity value={level} /><strong>{count}</strong></div>
                          <div className="meter"><i className={level} style={{ width: `${total ? count / total * 100 : 0}%` }} /></div>
                        </div>
                      })}
                      <div className="provider-info">
                        <span>Event sources</span>
                        {Object.entries(stats?.events_by_provider || {}).map(([name, count]) =>
                          <div key={name}><span title={name}>{name.replace('Microsoft-Windows-', '')}</span><b>{count.toLocaleString()}</b></div>
                        )}
                      </div>
                    </div>
                  </section>

                  <section className="panel table-panel">
                    <div className="panel-heading">
                      <div><h2>Recent detection alerts</h2><p>Latest rule matches from the SIEM engine</p></div>
                      <button className="text-button" onClick={() => setPage('alerts')}>View all <ChevronRight size={15} /></button>
                    </div>
                    <AlertTable rows={alerts.slice(0, 5)} />
                  </section>
                </>
              )}

              {page === 'events' && (
                <section className="panel table-panel">
                  <div className="panel-heading">
                    <div><h2>Windows event telemetry</h2><p>{events.length} records shown · latest 50</p></div>
                    <div className="search-box"><Search size={16} /><input value={eventSearch} onChange={e => setEventSearch(e.target.value)} placeholder="Search process, user, provider…" /></div>
                  </div>
                  <div className="table-scroll"><table>
                    <thead><tr><th>TIME</th><th>EVENT ID</th><th>PROVIDER</th><th>COMPUTER</th><th>USERNAME</th><th>PROCESS</th></tr></thead>
                    <tbody>{events.map(event => <tr key={event.id}>
                      <td className="muted-cell">{formatDate(event.timestamp)}</td>
                      <td><span className="event-id">{event.event_id}</span></td>
                      <td>{(event.provider || 'Unknown').replace('Microsoft-Windows-', '')}</td>
                      <td>{event.computer || '—'}</td><td>{event.username || '—'}</td>
                      <td className="process-cell">{event.process_name || '—'}</td>
                    </tr>)}</tbody>
                  </table></div>
                  {events.length === 0 && <Empty text="No events match this search." />}
                </section>
              )}

              {page === 'alerts' && (
                <section className="panel table-panel">
                  <div className="panel-heading"><div><h2>Detection alerts</h2><p>{alerts.length} latest alerts generated by detection rules</p></div></div>
                  <AlertTable rows={alerts} />
                  {alerts.length === 0 && <Empty text="No detection alerts found." />}
                </section>
              )}

              {page === 'incidents' && (
                <section className="panel table-panel">
                  <div className="panel-heading"><div><h2>Incident register</h2><p>Track investigation progress and analyst notes</p></div></div>
                  <div className="table-scroll"><table>
                    <thead><tr><th>INCIDENT</th><th>SEVERITY</th><th>STATUS</th><th>LAST UPDATED</th><th>UPDATE STATUS</th></tr></thead>
                    <tbody>{incidents.map(incident => <tr key={incident.id}>
                      <td><strong>{incident.title}</strong><small className="sub-cell">{incident.description || 'No description'}</small></td>
                      <td><Severity value={incident.severity} /></td>
                      <td><span className={`incident-status ${incident.status}`}>{incident.status}</span></td>
                      <td className="muted-cell">{formatDate(incident.updated_at)}</td>
                      <td><select className="status-select" value={incident.status}
                        onChange={e => updateIncident(incident.id, e.target.value)}>
                        <option value="open">Open</option><option value="investigating">Investigating</option>
                        <option value="resolved">Resolved</option><option value="closed">Closed</option>
                      </select></td>
                    </tr>)}</tbody>
                  </table></div>
                  {incidents.length === 0 && <Empty text="No incidents recorded yet. Create one to start tracking an investigation." />}
                </section>
              )}
            </>
          )}
        </div>

        <footer className="footer"><span>SentinelForge SIEM</span><span><CircleDot size={12} /> Local SOC environment · Data refreshes every 30 seconds</span></footer>
      </main>

      {showCreate && <div className="modal-backdrop" onClick={() => setShowCreate(false)}>
        <form className="incident-modal" onSubmit={createIncident} onClick={e => e.stopPropagation()}>
          <div className="modal-heading"><div><h2>New incident</h2><p>Create an investigation record</p></div>
            <button type="button" className="icon-button" onClick={() => setShowCreate(false)}>×</button></div>
          <label>Incident title<input required minLength={3} maxLength={200} value={form.title} onChange={e => setForm({ ...form, title: e.target.value })} placeholder="e.g. Suspicious account activity" /></label>
          <label>Description<textarea maxLength={5000} value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} placeholder="Describe the observed activity…" /></label>
          <label>Severity<select value={form.severity} onChange={e => setForm({ ...form, severity: e.target.value })}>
            <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
          </select></label>
          <label>Analyst notes<textarea maxLength={10000} value={form.analyst_notes} onChange={e => setForm({ ...form, analyst_notes: e.target.value })} placeholder="Initial triage notes…" /></label>
          <div className="modal-actions"><button type="button" className="secondary-button" onClick={() => setShowCreate(false)}>Cancel</button><button className="primary-button" type="submit"><Plus size={16} /> Create incident</button></div>
        </form>
      </div>}
    </div>
  )
}

function Metric({ icon, label, value, note }: { icon: React.ReactNode; label: string; value?: number; note: string }) {
  return <div className="metric-card"><div className="metric-top"><span>{label}</span><i>{icon}</i></div>
    <strong>{(value ?? 0).toLocaleString()}</strong><small>{note}</small></div>
}

function AlertTable({ rows }: { rows: Alert[] }) {
  return <div className="table-scroll"><table>
    <thead><tr><th>DETECTION</th><th>SEVERITY</th><th>STATUS</th><th>MITRE ATT&CK</th><th>SOURCE EVENT</th><th>CREATED</th></tr></thead>
    <tbody>{rows.map(alert => <tr key={alert.id}>
      <td><strong>{alert.title}</strong><small className="sub-cell">{alert.description}</small></td>
      <td><Severity value={alert.severity} /></td>
      <td><span className={`incident-status ${alert.status}`}>{alert.status}</span></td>
      <td>{alert.mitre_technique || '—'}</td>
      <td><span className="event-id">{alert.source_event_type ?? '—'}</span></td>
      <td className="muted-cell">{formatDate(alert.created_at)}</td>
    </tr>)}</tbody>
  </table></div>
}

function Empty({ text }: { text: string }) {
  return <div className="empty-state"><Clock3 size={23} /><p>{text}</p></div>
}

export default App
