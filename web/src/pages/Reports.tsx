import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer,
} from 'recharts'
import {
  Download, ShieldCheck, Activity, BookOpen, Filter, Monitor, Boxes, LayoutGrid, Fingerprint, UserX,
} from 'lucide-react'
import {
  reportsAPI, eventsAPI, agentsAPI, riskAPI,
  type RuleReportRow, type Agent, type ComplianceReport,
  type SensitiveTypesReport, type AgentReportData, type RuleReportData, type GroupReportRow,
  type RiskUser,
} from '../api/client'
import { format, subDays } from 'date-fns'

type Tab = 'overview' | 'risk' | 'agent' | 'rule' | 'group'

const TABS: { key: Tab; label: string; icon: typeof Monitor }[] = [
  { key: 'overview', label: 'Genel Bakış', icon: LayoutGrid },
  { key: 'risk',     label: 'Risk Skoru',  icon: UserX },
  { key: 'agent',    label: 'Ajan Bazlı',  icon: Monitor },
  { key: 'rule',     label: 'Kural Bazlı', icon: BookOpen },
  { key: 'group',    label: 'Grup Bazlı',  icon: Boxes },
]

const RISK_META: Record<string, { label: string; cls: string; bar: string }> = {
  critical: { label: 'Kritik', cls: 'text-red-400',    bar: '#ef4444' },
  high:     { label: 'Yüksek', cls: 'text-orange-400', bar: '#f59e0b' },
  medium:   { label: 'Orta',   cls: 'text-yellow-400', bar: '#eab308' },
  low:      { label: 'Düşük',  cls: 'text-gray-400',   bar: '#6b7280' },
}

function RiskPanel({ from, to }: { from: string; to: string }) {
  const { data, isLoading } = useQuery({
    queryKey: ['user-risk', from, to],
    queryFn: () => riskAPI.users({ from, to }).then(r => r.data),
  })
  const users: RiskUser[] = data?.users ?? []
  const maxScore = Math.max(...users.map(u => u.score), 1)

  return (
    <Section title="En Riskli Kullanıcılar" icon={UserX}>
      <p className="text-xs text-gray-500 -mt-1">
        Olaylar kullanıcı bazında ağırlıklandırılır (kritik ×10, uyarı ×4; engelleme/alarm bonuslu).
      </p>
      {isLoading ? (
        <p className="text-gray-500 text-sm py-6 text-center">Yükleniyor…</p>
      ) : users.length === 0 ? (
        <p className="text-gray-600 text-sm py-6 text-center">Bu dönemde kullanıcı olayı yok</p>
      ) : (
        <div className="space-y-2">
          {users.map((u, i) => {
            const meta = RISK_META[u.level] ?? RISK_META.low
            return (
              <div key={u.user} className="flex items-center gap-3">
                <span className="text-xs text-gray-600 w-5 text-right tabular">{i + 1}</span>
                <span className="text-sm text-gray-200 w-40 shrink-0 truncate font-mono" title={u.user}>{u.user}</span>
                <div className="flex-1 h-6 rounded-md overflow-hidden" style={{ background: 'var(--s1)' }}>
                  <div className="h-full rounded-md flex items-center justify-end px-2 transition-all"
                       style={{ width: `${Math.max((u.score / maxScore) * 100, 6)}%`, background: meta.bar }}>
                    <span className="text-[10px] font-bold text-white tabular">{u.score}</span>
                  </div>
                </div>
                <span className={`text-xs font-medium w-14 ${meta.cls}`}>{meta.label}</span>
                <div className="text-[11px] text-gray-500 w-40 shrink-0 hidden md:block tabular">
                  {u.total_events} olay · {u.critical_events} kritik · {u.blocked_events} blok
                </div>
              </div>
            )
          })}
        </div>
      )}
    </Section>
  )
}

const toISO = (d: Date) => d.toISOString()

function Section({ title, icon: Icon, children, action }: { title: string; icon: typeof Monitor; children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="card space-y-4 animate-fade-in">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
          <Icon className="w-4 h-4 text-blue-400" /> {title}
        </h2>
        {action}
      </div>
      {children}
    </div>
  )
}

function Stat({ label, value, color }: { label: string; value: number | string; color: string }) {
  return (
    <div className="rounded-lg p-3 text-center" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
      <p className={`text-2xl font-display font-bold tabular ${color}`}>{value}</p>
      <p className="text-xs text-gray-500 mt-0.5">{label}</p>
    </div>
  )
}

function HBars({ rows, label }: { rows: { name: string; count: number }[]; label?: string }) {
  const max = Math.max(...rows.map(r => r.count), 1)
  if (rows.length === 0) return <p className="text-xs text-gray-600 py-3 text-center">{label ?? 'Veri yok'}</p>
  return (
    <div className="space-y-2">
      {rows.map((r, i) => (
        <div key={i} className="flex items-center gap-3">
          <span className="text-xs text-gray-300 w-40 shrink-0 truncate" title={r.name}>{r.name}</span>
          <div className="flex-1 h-5 rounded-md overflow-hidden" style={{ background: 'var(--s1)' }}>
            <div className="h-full rounded-md bg-blue-600 flex items-center justify-end px-2"
              style={{ width: `${Math.max((r.count / max) * 100, r.count > 0 ? 6 : 0)}%` }}>
              {r.count > 0 && <span className="text-[10px] font-bold text-white tabular">{r.count}</span>}
            </div>
          </div>
          <span className="text-xs text-gray-500 w-10 text-right tabular">{r.count}</span>
        </div>
      ))}
    </div>
  )
}

function TrendChart({ data }: { data: { day: string; count: number }[] }) {
  if (data.length === 0) return <p className="text-xs text-gray-600 py-3 text-center">Bu aralıkta olay yok</p>
  return (
    <ResponsiveContainer width="100%" height={160}>
      <AreaChart data={data} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
        <defs>
          <linearGradient id="rt" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
            <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
          </linearGradient>
        </defs>
        <XAxis dataKey="day" tick={{ fill: '#6b7280', fontSize: 9 }} axisLine={false} tickLine={false} />
        <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
        <Tooltip contentStyle={{ background: '#11161f', border: '1px solid #1f2733', borderRadius: 8, fontSize: 12 }} />
        <Area type="monotone" dataKey="count" stroke="#3b82f6" fill="url(#rt)" strokeWidth={2} />
      </AreaChart>
    </ResponsiveContainer>
  )
}

export default function Reports() {
  const [tab, setTab] = useState<Tab>('overview')
  const [from, setFrom] = useState(() => format(subDays(new Date(), 30), 'yyyy-MM-dd'))
  const [to, setTo] = useState(() => format(new Date(), 'yyyy-MM-dd'))
  const [agentId, setAgentId] = useState('')
  const [rule, setRule] = useState('')

  const fromISO = toISO(new Date(from + 'T00:00:00'))
  const toISO_ = toISO(new Date(to + 'T23:59:59'))

  const { data: agents = [] } = useQuery<Agent[]>({ queryKey: ['agents'], queryFn: () => agentsAPI.list().then(r => r.data) })

  const { data: compliance } = useQuery<ComplianceReport>({
    queryKey: ['compliance', fromISO, toISO_], queryFn: () => reportsAPI.compliance(fromISO, toISO_).then(r => r.data), enabled: tab === 'overview',
  })
  const { data: sensitive } = useQuery<SensitiveTypesReport>({
    queryKey: ['sens', fromISO, toISO_], queryFn: () => reportsAPI.sensitiveTypes(fromISO, toISO_).then(r => r.data), enabled: tab === 'overview',
  })
  const { data: byRuleData } = useQuery<{ rows: RuleReportRow[] }>({
    queryKey: ['by-rule', fromISO, toISO_], queryFn: () => reportsAPI.byRule(fromISO, toISO_).then(r => r.data),
  })
  const { data: byGroupData } = useQuery<{ rows: GroupReportRow[] }>({
    queryKey: ['by-group', fromISO, toISO_], queryFn: () => reportsAPI.byGroup(fromISO, toISO_).then(r => r.data), enabled: tab === 'group',
  })
  const { data: agentRep } = useQuery<AgentReportData>({
    queryKey: ['agent-rep', agentId, fromISO, toISO_], queryFn: () => reportsAPI.agentDetail(agentId, fromISO, toISO_).then(r => r.data), enabled: tab === 'agent' && !!agentId,
  })
  const { data: ruleRep } = useQuery<RuleReportData>({
    queryKey: ['rule-rep', rule, fromISO, toISO_], queryFn: () => reportsAPI.ruleDetail(rule, fromISO, toISO_).then(r => r.data), enabled: tab === 'rule' && !!rule,
  })

  function exportEvents(ruleDescription?: string) {
    eventsAPI.exportCSV(fromISO, toISO_, ruleDescription).then(r => {
      const url = URL.createObjectURL(r.data)
      const a = document.createElement('a'); a.href = url
      a.download = ruleDescription ? `kural-raporu-${Date.now()}.csv` : `olaylar-${format(new Date(), 'yyyyMMdd')}.csv`
      a.click(); URL.revokeObjectURL(url)
    })
  }

  const ruleRows = byRuleData?.rows ?? []

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <div className="flex items-end justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-display font-bold text-white tracking-tight">Raporlar</h1>
          <p className="text-gray-500 text-sm mt-1">Genel · ajan · kural · grup bazlı analiz ve dışa aktarım</p>
        </div>
        <button onClick={() => exportEvents()} className="btn-ghost"><Download className="w-4 h-4" /> Tüm Olaylar (CSV)</button>
      </div>

      {}
      <div className="card flex flex-wrap gap-3 items-center">
        <Filter className="w-4 h-4 text-gray-500" />
        <div className="flex items-center gap-1.5">
          <label className="text-xs text-gray-500">Başlangıç</label>
          <input type="date" value={from} onChange={e => setFrom(e.target.value)} className="input py-1.5 text-xs w-36" />
        </div>
        <div className="flex items-center gap-1.5">
          <label className="text-xs text-gray-500">Bitiş</label>
          <input type="date" value={to} onChange={e => setTo(e.target.value)} className="input py-1.5 text-xs w-36" />
        </div>
        <div className="flex gap-1.5 ml-auto">
          {[{ l: '7G', d: 7 }, { l: '30G', d: 30 }, { l: '90G', d: 90 }].map(p => (
            <button key={p.l} onClick={() => { setFrom(format(subDays(new Date(), p.d), 'yyyy-MM-dd')); setTo(format(new Date(), 'yyyy-MM-dd')) }}
              className="btn-ghost text-xs py-1 px-2.5">{p.l}</button>
          ))}
        </div>
      </div>

      {}
      <div className="flex gap-1 p-1 rounded-xl w-fit" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
        {TABS.map(t => (
          <button key={t.key} onClick={() => setTab(t.key)}
            className={`flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all ${
              tab === t.key ? 'bg-blue-600 text-white' : 'text-gray-400 hover:text-white'
            }`}>
            <t.icon className="w-3.5 h-3.5" /> {t.label}
          </button>
        ))}
      </div>

      {tab === 'risk' && <RiskPanel from={fromISO} to={toISO_} />}

      {}
      {tab === 'overview' && (
        <div className="space-y-5">
          {compliance && (
            <Section title="ISO 27001 / KVKK Uyumluluk" icon={ShieldCheck}>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <Stat label="Hassas Veri Olayı" value={compliance.kvkk_sensitive_events} color="text-red-400" />
                <Stat label="Alarm Onay Oranı" value={`%${compliance.alert_ack_rate_pct}`} color="text-green-400" />
                <Stat label="Ort. Yanıt (dk)" value={compliance.avg_response_time_min} color="text-blue-400" />
                <Stat label="Ajan Kapsama" value={`%${compliance.agent_coverage_pct}`} color="text-indigo-400" />
              </div>
            </Section>
          )}
          {sensitive && (
            <Section title="Hassas Veri Türü Dağılımı" icon={Fingerprint}>
              <HBars rows={sensitive.types.map(t => ({ name: t.label, count: t.count }))} label="Tespit yok" />
            </Section>
          )}
          <Section title="Kurallara Göre Olaylar" icon={BookOpen}>
            <HBars rows={ruleRows.map(r => ({ name: r.rule_description, count: r.count }))} label="Kural tetikleyen olay yok" />
          </Section>
        </div>
      )}

      {}
      {tab === 'agent' && (
        <div className="space-y-5">
          <div className="card">
            <label className="block text-xs text-gray-400 mb-1.5">Ajan seçin</label>
            <select value={agentId} onChange={e => setAgentId(e.target.value)} className="select w-full max-w-md">
              <option value="">— Ajan seçin —</option>
              {agents.map(a => <option key={a.id} value={a.id}>{a.hostname} ({a.ip_address || a.id.slice(0, 8)})</option>)}
            </select>
          </div>

          {!agentId && <div className="card text-center py-12 text-gray-600"><Monitor className="w-8 h-8 mx-auto mb-2 text-gray-700" /><p className="text-sm">Rapor için bir ajan seçin</p></div>}

          {agentId && agentRep && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <Stat label="Toplam Olay" value={agentRep.total_events} color="text-blue-400" />
                <Stat label="Kritik Olay" value={agentRep.critical_events} color="text-red-400" />
                <Stat label="Olay Türü" value={agentRep.events_by_type.length} color="text-indigo-400" />
                <div className="rounded-lg p-3 flex flex-col items-center justify-center" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
                  <Link to={`/agents/${agentId}`} className="text-xs text-blue-400 hover:underline">Ajan Detayı →</Link>
                  <span className={`text-[10px] mt-1 ${agentRep.agent.status === 'active' ? 'text-green-400' : 'text-gray-500'}`}>{agentRep.agent.status}</span>
                </div>
              </div>
              <Section title="Günlük Olay Trendi" icon={Activity}><TrendChart data={agentRep.trend} /></Section>
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                <Section title="Olay Türü Dağılımı" icon={LayoutGrid}>
                  <HBars rows={agentRep.events_by_type.map(t => ({ name: t.type.replace(/_/g, ' '), count: t.count }))} />
                </Section>
                <Section title="Tetiklenen Kurallar" icon={BookOpen}>
                  <HBars rows={agentRep.events_by_rule.map(r => ({ name: r.rule_description, count: r.count }))} label="Kural tetiklenmedi" />
                </Section>
              </div>
            </>
          )}
        </div>
      )}

      {}
      {tab === 'rule' && (
        <div className="space-y-5">
          <div className="card">
            <label className="block text-xs text-gray-400 mb-1.5">Kural seçin (tetiklenen kurallardan)</label>
            <select value={rule} onChange={e => setRule(e.target.value)} className="select w-full max-w-2xl">
              <option value="">— Kural seçin —</option>
              {ruleRows.map((r, i) => <option key={i} value={r.rule_description}>{r.rule_description} ({r.count})</option>)}
            </select>
            {ruleRows.length === 0 && <p className="text-xs text-gray-600 mt-1.5">Seçilen tarih aralığında tetiklenmiş kural yok.</p>}
          </div>

          {!rule && <div className="card text-center py-12 text-gray-600"><BookOpen className="w-8 h-8 mx-auto mb-2 text-gray-700" /><p className="text-sm">Rapor için bir kural seçin</p></div>}

          {rule && ruleRep && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <Stat label="Toplam Olay" value={ruleRep.total_events} color="text-blue-400" />
                <Stat label="Etkilenen Ajan" value={ruleRep.events_by_agent.length} color="text-indigo-400" />
                {ruleRep.by_severity.map(s => (
                  <Stat key={s.severity} label={s.severity} value={s.count} color={s.severity === 'critical' ? 'text-red-400' : s.severity === 'warning' ? 'text-amber-400' : 'text-gray-300'} />
                ))}
              </div>
              <Section title="Günlük Trend" icon={Activity} action={
                <button onClick={() => exportEvents(rule)} className="btn-ghost text-xs py-1"><Download className="w-3.5 h-3.5" /> CSV</button>
              }><TrendChart data={ruleRep.trend} /></Section>
              <Section title="Ajan Bazında Dağılım" icon={Monitor}>
                <HBars rows={ruleRep.events_by_agent.map(a => ({ name: a.hostname || a.agent_id.slice(0, 8), count: a.count }))} label="Veri yok" />
              </Section>
            </>
          )}
        </div>
      )}

      {}
      {tab === 'group' && (
        <Section title="Gruba Göre Olay Dağılımı" icon={Boxes}>
          {(byGroupData?.rows ?? []).length === 0 ? (
            <p className="text-xs text-gray-600 py-3 text-center">Grup verisi yok. Ajanları gruplara atayın.</p>
          ) : (
            <div className="overflow-hidden rounded-lg border" style={{ borderColor: 'var(--line)' }}>
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-xs text-gray-500" style={{ background: 'var(--s1)', borderBottom: '1px solid var(--line)' }}>
                    <th className="text-left px-4 py-2.5 font-medium">Grup</th>
                    <th className="text-right px-4 py-2.5 font-medium w-24">Ajan</th>
                    <th className="text-right px-4 py-2.5 font-medium w-28">Toplam</th>
                    <th className="text-right px-4 py-2.5 font-medium w-28">Kritik</th>
                  </tr>
                </thead>
                <tbody>
                  {(byGroupData?.rows ?? []).map(g => (
                    <tr key={g.group_id} className="table-row">
                      <td className="px-4 py-2.5 text-xs text-gray-200">{g.group_name}</td>
                      <td className="px-4 py-2.5 text-right text-xs font-mono text-gray-300">{g.agent_count}</td>
                      <td className="px-4 py-2.5 text-right text-xs font-mono text-white">{g.total_events.toLocaleString()}</td>
                      <td className="px-4 py-2.5 text-right text-xs font-mono text-red-400">{g.critical_events.toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Section>
      )}
    </div>
  )
}
