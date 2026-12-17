
import { useEffect, useState} from 'react'
import {
  Activity,
  ShieldCheck,
  ShieldAlert,
  Database,
  Wifi,
  RefreshCw,
  Server,
  Clock3,
  Globe,
} from 'lucide-react'

import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { ReactNode } from 'react'

import { getStats, getStatsSummary } from './services/statsServices'
import type { DNSStats, DNSStatsSummary } from './types/stats'

function App() {
  const [summary, setSummary] = useState<DNSStatsSummary | null>(null)
  const [history, setHistory] = useState<DNSStats[]>([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')

  const loadData = async () => {
    setRefreshing(true)

    try {
      const [summaryData, historyData] = await Promise.all([
        getStatsSummary(),
        getStats(),
      ])

      setSummary(summaryData)
      setHistory(historyData)
      setError('')
    } catch (err) {
      console.error('Erro ao carregar estatísticas:', err)
      setError('Não foi possível comunicar com a API.')
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }

  useEffect(() => {
    loadData()
    const interval = setInterval(loadData, 30000)

    return () => clearInterval(interval)
  }, [])

  const formatNumber = (value: number) =>
    value.toLocaleString('pt-PT')

  const latestRecord = history.length > 0 ? history[0] : null

  const cacheEfficiency =
    summary && summary.cache_hits + summary.cache_misses > 0
      ? (
          (summary.cache_hits /
            (summary.cache_hits + summary.cache_misses)) *
          100
        ).toFixed(1)
      : '0.0'

  // Os gráficos usam os registos históricos reais da API.
  const chartData = [...history]
    .slice(0, 20)
    .reverse()
    .map((record) => ({
      time: new Date(record.timestamp).toLocaleTimeString('pt-PT', {
        hour: '2-digit',
        minute: '2-digit',
      }),
      queries: record.total_queries,
      blocked: record.blocked_queries,
      allowed: record.allowed_queries,
    }))

  const pieData = [
    { name: 'Permitidos', value: summary?.allowed_queries ?? 0 },
    { name: 'Bloqueados', value: summary?.blocked_queries ?? 0 },
  ]

  return (
    <main className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={21} />
          </div>
          <div>
            <h1>NETSHIELD</h1>
            <span>DNS SECURITY MONITOR</span>
          </div>
        </div>

        <div className="topbar-right">
          <div className="connection-status">
            <span className={`status-light ${error ? 'offline' : ''}`} />
            {error ? 'API OFFLINE' : loading ? 'A LIGAR' : 'API ONLINE'}
          </div>

          <button
            className="refresh-button"
            onClick={loadData}
            disabled={refreshing}
            title="Atualizar dados"
          >
            <RefreshCw size={15} className={refreshing ? 'spinning' : ''} />
            <span>Atualizar</span>
          </button>
        </div>
      </header>

      <div className="main-content">
        <div className="page-heading">
          <div>
            <div className="breadcrumb">MONITORIZAÇÃO / OVERVIEW</div>
            <h2>Network Overview</h2>
            <p>Visão geral da atividade DNS e proteção da rede.</p>
          </div>

          <div className="update-info">
            <Clock3 size={14} />
            Atualização automática: 30 segundos
          </div>
        </div>

        {error && (
          <div className="error-message">
            <ShieldAlert size={17} />
            {error}
          </div>
        )}

        {/* KPI row */}
        <section className="kpi-grid">
          <Kpi
            label="TOTAL DNS QUERIES"
            value={summary ? formatNumber(summary.total_queries) : '—'}
            icon={<Globe size={17} />}
            color="blue"
          />

          <Kpi
            label="ALLOWED QUERIES"
            value={summary ? formatNumber(summary.allowed_queries) : '—'}
            icon={<ShieldCheck size={17} />}
            color="green"
          />

          <Kpi
            label="BLOCKED QUERIES"
            value={summary ? formatNumber(summary.blocked_queries) : '—'}
            icon={<ShieldAlert size={17} />}
            color="red"
          />

          <Kpi
            label="BLOCK RATE"
            value={summary ? `${summary.block_percentage.toFixed(2)}%` : '—'}
            icon={<Activity size={17} />}
            color="orange"
          />
        </section>

        {/* Charts */}
        <section className="dashboard-grid">
          <Panel
            title="DNS Query Activity"
            subtitle="Pedidos por registo recebido"
            tag="HISTÓRICO"
          >
            <div className="chart-container">
              {chartData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData}>
                    <defs>
                      <linearGradient id="queryGradient" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#38a8e8" stopOpacity={0.28} />
                        <stop offset="95%" stopColor="#38a8e8" stopOpacity={0} />
                      </linearGradient>
                    </defs>

                    <CartesianGrid stroke="#263445" strokeDasharray="3 3" vertical={false} />
                    <XAxis
                      dataKey="time"
                      tick={{ fill: '#8293a8', fontSize: 10 }}
                      axisLine={{ stroke: '#344357' }}
                      tickLine={false}
                    />
                    <YAxis
                      tick={{ fill: '#8293a8', fontSize: 10 }}
                      axisLine={false}
                      tickLine={false}
                      width={35}
                    />
                    <Tooltip
                      contentStyle={{
                        background: '#111d2b',
                        border: '1px solid #344357',
                        borderRadius: '6px',
                        color: '#e5edf7',
                        fontSize: '12px',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="queries"
                      name="DNS Queries"
                      stroke="#38a8e8"
                      strokeWidth={2}
                      fill="url(#queryGradient)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <EmptyChart loading={loading} />
              )}
            </div>
          </Panel>

          <Panel
            title="DNS Filtering"
            subtitle="Distribuição de pedidos"
            tag="TRAFFIC"
          >
            <div className="pie-layout">
              <div className="pie-chart">
                {summary && summary.total_queries > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={pieData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius="65%"
                        outerRadius="88%"
                        paddingAngle={3}
                        stroke="none"
                      >
                        <Cell fill="#28bd91" />
                        <Cell fill="#e45b70" />
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          background: '#111d2b',
                          border: '1px solid #344357',
                          borderRadius: '6px',
                          color: '#e5edf7',
                          fontSize: '12px',
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <EmptyChart loading={loading} />
                )}
                <div className="pie-center">
                  <strong>{summary ? formatNumber(summary.total_queries) : '—'}</strong>
                  <span>TOTAL</span>
                </div>
              </div>

              <div className="pie-legend">
                <Legend
                  color="#28bd91"
                  label="Permitidos"
                  value={summary ? formatNumber(summary.allowed_queries) : '—'}
                />
                <Legend
                  color="#e45b70"
                  label="Bloqueados"
                  value={summary ? formatNumber(summary.blocked_queries) : '—'}
                />
              </div>
            </div>
          </Panel>

          <Panel
            title="DNS Cache Performance"
            subtitle="Eficiência de utilização da cache"
            tag="PERFORMANCE"
          >
            <div className="cache-main">
              <strong>{cacheEfficiency}%</strong>
              <span>Cache hit ratio</span>
            </div>

            <div className="horizontal-progress">
              <div style={{ width: `${cacheEfficiency}%` }} />
            </div>

            <div className="cache-breakdown">
              <div>
                <span className="legend-square green-square" />
                <span>Cache Hits</span>
                <strong>{summary ? formatNumber(summary.cache_hits) : '—'}</strong>
              </div>
              <div>
                <span className="legend-square grey-square" />
                <span>Cache Misses</span>
                <strong>{summary ? formatNumber(summary.cache_misses) : '—'}</strong>
              </div>
            </div>
          </Panel>

          <Panel
            title="Device Information"
            subtitle="Informação do dispositivo registado"
            tag="HARDWARE"
          >
            <div className="device-overview">
              <div className="device-symbol">
                <Server size={24} />
              </div>
              <div className="device-info">
                <strong>ESP32 NetShield</strong>
                <span>esp32-netshield</span>
              </div>
              <span className="registered-badge">REGISTADO</span>
            </div>

            <div className="device-metrics">
              <div>
                <span>Dispositivos</span>
                <strong>{summary ? summary.devices_count : '—'}</strong>
              </div>
              <div>
                <span>Último registo</span>
                <strong className="last-seen">
                  {latestRecord
                    ? new Date(latestRecord.timestamp).toLocaleString('pt-PT')
                    : 'Sem dados'}
                </strong>
              </div>
            </div>

            <div className="backend-info">
              <Wifi size={14} />
              <span>FastAPI</span>
              <span className="backend-separator">·</span>
              <Database size={14} />
              <span>SQLite</span>
            </div>
          </Panel>
        </section>

        {/* History table */}
        <section className="panel history-panel">
          <div className="panel-header">
            <div>
              <h3>Recent DNS Statistics</h3>
              <p>Últimos registos recebidos pelo sistema</p>
            </div>
            <span className="record-count">{history.length} registos</span>
          </div>

          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>DEVICE</th>
                  <th>TIMESTAMP</th>
                  <th>QUERIES</th>
                  <th>ALLOWED</th>
                  <th>BLOCKED</th>
                  <th>CACHE HITS</th>
                  <th>CACHE MISSES</th>
                </tr>
              </thead>
              <tbody>
                {history.length > 0 ? (
                  history.slice(0, 10).map((record) => (
                    <tr key={record.id}>
                      <td className="muted-cell">#{record.id}</td>
                      <td>{record.device_id}</td>
                      <td className="muted-cell">
                        {new Date(record.timestamp).toLocaleString('pt-PT')}
                      </td>
                      <td>{formatNumber(record.total_queries)}</td>
                      <td className="green-cell">{formatNumber(record.allowed_queries)}</td>
                      <td className="red-cell">{formatNumber(record.blocked_queries)}</td>
                      <td>{formatNumber(record.cache_hits)}</td>
                      <td>{formatNumber(record.cache_misses)}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={8} className="empty-table">
                      {loading ? 'A carregar dados...' : 'Sem registos disponíveis.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        <footer className="footer">
          <span>NETSHIELD · DNS NETWORK PROTECTION</span>
          <span>Dashboard v1.0</span>
        </footer>
      </div>
    </main>
  )
}

function Kpi({
  label,
  value,
  icon,
  color,
}: {
  label: string
  value: string
  icon: ReactNode
  color: string
}) {
  return (
    <div className="kpi-panel">
      <div className="kpi-top">
        <span>{label}</span>
        <div className={`kpi-icon ${color}`}>{icon}</div>
      </div>
      <strong className="kpi-value">{value}</strong>
    </div>
  )
}

function Panel({
  title,
  subtitle,
  tag,
  children,
}: {
  title: string
  subtitle: string
  tag: string
  children: ReactNode
}) {
  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h3>{title}</h3>
          <p>{subtitle}</p>
        </div>
        <span className="panel-tag">{tag}</span>
      </div>
      {children}
    </div>
  )
}

function Legend({
  color,
  label,
  value,
}: {
  color: string
  label: string
  value: string
}) {
  return (
    <div className="legend-row">
      <span className="legend-square" style={{ background: color }} />
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  )
}

function EmptyChart({ loading }: { loading: boolean }) {
  return (
    <div className="empty-chart">
      {loading ? 'A carregar dados...' : 'Sem dados para apresentar'}
    </div>
  )
}

export default App
