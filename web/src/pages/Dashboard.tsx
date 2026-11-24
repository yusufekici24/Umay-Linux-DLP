import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, Tooltip, ResponsiveContainer
} from 'recharts'
import { Activity, AlertTriangle, Monitor, Shield, TrendingUp, Clock, Fingerprint, Ban } from 'lucide-react'
import { reportsAPI, type DashboardData, type SensitiveTypesReport } from '../api/client'
import { formatDistanceToNow } from 'date-fns'
import { tr } from 'date-fns/locale'

const ACTION_META: Record<string, { label: string; color: string }> = {
  block:  { label: 'Block eylemi', color: '#ef4444' },
  alert:  { label: 'Alarm',      color: '#f59e0b' },
  notify: { label: 'Bildirim',   color: '#3b82f6' },
  log:    { label: 'Kayıt',      color: '#6b7280' },
}

const PIE_COLORS = ['#ef4444', '#f59e0b', '#3b82f6', '#22c55e', '#8b5cf6', '#ec4899', '#06b6d4']

function SeverityBadge({ severity }: { severity: string }) {
  if (severity === 'critical') return <span className="badge-critical">Kritik</span>
  if (severity === 'warning')  return <span className="badge-warning">Uyarı</span>
  return <span className="badge-info">Bilgi</span>
}

function StatCard({ title, value, icon: Icon, color, sub }: {
  title: string; value: number | string; icon: React.ElementType; color: string; sub?: string
}) {
  return (
    <div className="card flex items-start gap-4">
      <div className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${color}`}>
        <Icon className="w-5 h-5" />
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-gray-500 text-xs">{title}</p>
        <p className="text-2xl font-bold text-white mt-0.5">{value}</p>
        {sub && <p className="text-xs text-gray-600 mt-0.5">{sub}</p>}
      </div>
    </div>
  )
}

const CustomTooltip = ({ active, payload, label }: { active?: boolean; payload?: { name: string; value: number; color: string }[]; label?: string }) => {
  if (!active || !payload?.length) return null
  return (
    <div className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-xs">
      <p className="text-gray-400 mb-1">{label}</p>
      {payload.map((p) => (
        <p key={p.name} style={{ color: p.color }}>{p.value} olay</p>
      ))}
    </div>
  )
}

export default function Dashboard() {
  const { data, isLoading } = useQuery<DashboardData>({
    queryKey: ['dashboard'],
    queryFn: () => reportsAPI.dashboard().then((r) => r.data),
    refetchInterval: 30_000, 
  })

  const { data: sensitive } = useQuery<SensitiveTypesReport>({
    queryKey: ['sensitive-types'],
    queryFn: () => reportsAPI.sensitiveTypes().then((r) => r.data),
    refetchInterval: 30_000,
  })

  if (isLoading) return (
    <div className="flex items-center justify-center h-full text-gray-500">
      <div className="w-6 h-6 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mr-3" />
      Yükleniyor...
    </div>
  )

  const s = data?.summary
  const onlineRate = s ? Math.round((s.active_agents / Math.max(s.total_agents, 1)) * 100) : 0

  return (
    <div className="p-6 space-y-6">
      {}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white">Güvenlik Panosu</h1>
          <p className="text-gray-500 text-sm mt-0.5">
            Son güncelleme: {s ? formatDistanceToNow(new Date(s.generated_at), { addSuffix: true, locale: tr }) : '—'}
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs text-gray-500 bg-gray-900 border border-gray-800 rounded-lg px-3 py-2">
          <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
          Canlı İzleme Aktif
        </div>
      </div>

      {}
      <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        <StatCard title="Toplam Ajan"      value={s?.total_agents ?? 0}    icon={Monitor}       color="bg-blue-500/20 text-blue-400"   sub={`${s?.active_agents ?? 0} aktif`} />
        <StatCard title="Toplam Olay"      value={s?.total_events ?? 0}    icon={Activity}      color="bg-purple-500/20 text-purple-400" />
        <StatCard title="Açık Alarm"       value={s?.open_alerts ?? 0}     icon={AlertTriangle} color="bg-red-500/20 text-red-400"     sub={`${s?.total_alerts ?? 0} toplam`} />
        <StatCard title="Kritik Olay"      value={s?.critical_events ?? 0} icon={Shield}        color="bg-orange-500/20 text-orange-400" />
        <StatCard title="Ajan Kapsama"     value={`%${onlineRate}`}        icon={TrendingUp}    color="bg-green-500/20 text-green-400" />
        <StatCard title="Sunucu Sürümü"    value={s?.server_version ?? '—'} icon={Clock}        color="bg-gray-700/50 text-gray-400" />
      </div>

      {}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card lg:col-span-2">
          <h2 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Fingerprint className="w-4 h-4 text-red-400" />
            Hassas Veri Türü Dağılımı
            <span className="chip ml-auto tabular">{sensitive?.total ?? 0} tespit</span>
          </h2>
          {(sensitive?.types ?? []).every(t => t.count === 0) ? (
            <p className="text-xs text-gray-600 py-6 text-center">Henüz hassas veri tespiti yok</p>
          ) : (
            <div className="space-y-2.5">
              {(() => {
                const maxCount = Math.max(...(sensitive?.types ?? []).map(t => t.count), 1)
                return (sensitive?.types ?? []).map(t => (
                  <div key={t.key} className="flex items-center gap-3">
                    <span className="text-xs text-gray-300 w-28 shrink-0">{t.label}</span>
                    <div className="flex-1 h-5 bg-gray-900/60 rounded-md overflow-hidden">
                      <div className="h-full rounded-md transition-all flex items-center justify-end px-2"
                           style={{ width: `${Math.max((t.count / maxCount) * 100, t.count > 0 ? 8 : 0)}%`, background: t.color }}>
                        {t.count > 0 && <span className="text-[10px] font-bold text-white tabular">{t.count}</span>}
                      </div>
                    </div>
                    <span className="text-xs text-gray-500 w-10 text-right tabular">{t.count}</span>
                  </div>
                ))
              })()}
            </div>
          )}
        </div>

        {}
        <div className="card">
          <h2 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Ban className="w-4 h-4 text-amber-400" />
            Uygulanan Aksiyonlar
          </h2>
          <div className="space-y-3">
            {(sensitive?.actions ?? []).map(a => {
              const meta = ACTION_META[a.action] ?? { label: a.action, color: '#6b7280' }
              return (
                <div key={a.action} className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ background: meta.color }} />
                    <span className="text-xs text-gray-400">{meta.label}</span>
                  </div>
                  <span className="text-lg font-display font-bold tabular" style={{ color: meta.color }}>{a.count}</span>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {}
        <div className="card">
          <h2 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Activity className="w-4 h-4 text-blue-400" />
            Son 24 Saat Olay Trendi
          </h2>
          <ResponsiveContainer width="100%" height={180}>
            <AreaChart data={data?.hourly_trend ?? []} margin={{ top: 0, right: 0, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="grad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="hour" tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="count" stroke="#3b82f6" fill="url(#grad)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {}
        <div className="card">
          <h2 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Shield className="w-4 h-4 text-purple-400" />
            Olay Tipi Dağılımı (7 Gün)
          </h2>
          <div className="flex items-center">
            <ResponsiveContainer width="50%" height={180}>
              <PieChart>
                <Pie data={data?.type_distribution ?? []} cx="50%" cy="50%" innerRadius={50} outerRadius={75}
                  dataKey="count" paddingAngle={2}>
                  {(data?.type_distribution ?? []).map((_, i) => (
                    <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip formatter={(v) => [`${v} olay`]} contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: 8 }} />
              </PieChart>
            </ResponsiveContainer>
            <div className="flex-1 space-y-1.5 pr-2">
              {(data?.type_distribution ?? []).slice(0, 6).map((item, i) => (
                <div key={item.type} className="flex items-center gap-2">
                  <div className="w-2 h-2 rounded-full shrink-0" style={{ background: PIE_COLORS[i % PIE_COLORS.length] }} />
                  <span className="text-xs text-gray-400 flex-1 truncate">{item.type.replace(/_/g, ' ')}</span>
                  <span className="text-xs text-gray-500">{item.count}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {}
        <div className="card">
          <h2 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Monitor className="w-4 h-4 text-green-400" />
            En Aktif Ajanlar (7 Gün)
          </h2>
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={data?.top_agents ?? []} layout="vertical" margin={{ top: 0, right: 0, left: 10, bottom: 0 }}>
              <XAxis type="number" tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis type="category" dataKey="hostname" tick={{ fill: '#9ca3af', fontSize: 10 }} axisLine={false} tickLine={false} width={90} />
              <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: 8, fontSize: 12 }} />
              <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-red-400" />
              Son Açık Alarmlar
            </h2>
            <Link to="/alerts" className="text-xs text-blue-400 hover:text-blue-300">Tümü →</Link>
          </div>
          <div className="space-y-1 max-h-[260px] overflow-y-auto">
            {(data?.recent_alerts ?? []).length === 0 && (
              <div className="text-gray-600 text-sm text-center py-4">Açık alarm yok</div>
            )}
            {(data?.recent_alerts ?? []).map((alert) => {
              const d = alert.event?.details ?? {}
              const host = d.hostname || alert.event?.agent_id?.slice(0, 8) || '—'
              const typeLabel = (alert.event?.type ?? '').replace(/_/g, ' ') || 'olay'
              // Komut alarmlarında kim (sudo/su altında oturum sahibiyle birlikte)
              // neyi çalıştırdı göster; diğer türlerde mevcut alanlara düşülür.
              const who = d.login_user && d.login_user !== d.user
                ? `${d.user} (oturum: ${d.login_user})` : d.user
              const detail = d.cmdline
                ? [who, d.cmdline].filter(Boolean).join(' → ')
                : (d.rule_description || d.matched_value || d.path || d.match_types || '')
              return (
                <Link
                  to="/alerts"
                  key={alert.id}
                  className="flex items-start gap-2.5 py-2 px-2 rounded-lg hover:bg-white/5 transition-colors border-b border-gray-800/40 last:border-0"
                >
                  <SeverityBadge severity={alert.severity} />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-1.5 text-xs">
                      <Monitor className="w-3 h-3 text-gray-500 shrink-0" />
                      <span className="font-medium text-gray-200 truncate">{host}</span>
                      <span className="text-gray-600">·</span>
                      <span className="text-gray-400 truncate">{typeLabel}</span>
                    </div>
                    {detail && <p className="text-xs text-gray-500 mt-0.5 truncate" title={detail}>{detail}</p>}
                  </div>
                  <div className="text-right shrink-0">
                    <span className="text-[10px] uppercase font-medium px-1.5 py-0.5 rounded bg-red-500/10 text-red-400 border border-red-500/25">Açık</span>
                    <p className="text-[10px] text-gray-600 mt-1">
                      {formatDistanceToNow(new Date(alert.created_at), { addSuffix: true, locale: tr })}
                    </p>
                  </div>
                </Link>
              )
            })}
          </div>
        </div>
      </div>
    </div>
  )
}
