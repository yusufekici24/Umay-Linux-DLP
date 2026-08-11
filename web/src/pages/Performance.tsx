import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Area, ComposedChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from 'recharts'
import {
  Gauge, Database, Cloud, Cpu, HardDrive, Layers, RefreshCw, Zap, Server,
  CheckCircle2, AlertTriangle, XCircle, Info, Search, Boxes, ArrowRight,
} from 'lucide-react'
import { performanceAPI, eventsAPI, type PerformanceReport, type Assessment, type AssessmentLevel, type PerfSample } from '../api/client'
import { formatDistanceToNow } from 'date-fns'
import { tr } from 'date-fns/locale'

/* ── Biçimlendirme ──────────────────────────────────────────────────── */

const nf = new Intl.NumberFormat('tr-TR')

function fmtInt(v: number | undefined): string {
  return nf.format(Math.round(v ?? 0))
}

function fmtBytes(v: number | undefined): string {
  const n = v ?? 0
  if (n <= 0) return '0 B'
  if (n < 1024) return `${n} B`
  const units = ['KB', 'MB', 'GB', 'TB', 'PB']
  let val = n / 1024
  let i = 0
  while (val >= 1024 && i < units.length - 1) { val /= 1024; i++ }
  return `${val.toFixed(1)} ${units[i]}`
}

function fmtRate(v: number | undefined): string {
  const n = v ?? 0
  if (n === 0) return '0'
  if (n < 0.01) return '<0,01'
  if (n < 10) return n.toFixed(2).replace('.', ',')
  return nf.format(Math.round(n))
}

function fmtPct(v: number | undefined, digits = 1): string {
  return `%${(v ?? 0).toFixed(digits).replace('.', ',')}`
}

function fmtDuration(sec: number | undefined): string {
  const s = sec ?? 0
  if (s <= 0) return '—'
  if (s < 60) return `${Math.round(s)} sn`
  if (s < 3600) return `${Math.round(s / 60)} dk`
  if (s < 86400) return `${(s / 3600).toFixed(1)} saat`
  return `${(s / 86400).toFixed(1)} gün`
}

function fmtUptime(sec: number): string {
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  if (d > 0) return `${d}g ${h}s`
  if (h > 0) return `${h}s ${m}d`
  return `${m}d`
}

function clockLabel(iso: string): string {
  const d = new Date(iso)
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

/* ── Seviye görselleri ──────────────────────────────────────────────── */

const LEVEL_META: Record<AssessmentLevel, {
  label: string; text: string; border: string; bg: string; dot: string; Icon: React.ElementType
}> = {
  ok:       { label: 'Sağlıklı',  text: 'text-emerald-400', border: 'border-emerald-500/25', bg: 'bg-emerald-500/[0.07]', dot: 'bg-emerald-500', Icon: CheckCircle2 },
  info:     { label: 'Bilgi',     text: 'text-sky-400',     border: 'border-sky-500/25',     bg: 'bg-sky-500/[0.07]',     dot: 'bg-sky-500',     Icon: Info },
  warn:     { label: 'Dikkat',    text: 'text-amber-400',   border: 'border-amber-500/25',   bg: 'bg-amber-500/[0.07]',   dot: 'bg-amber-500',   Icon: AlertTriangle },
  critical: { label: 'Kritik',    text: 'text-red-400',     border: 'border-red-500/25',     bg: 'bg-red-500/[0.07]',     dot: 'bg-red-500',     Icon: XCircle },
}

const AREA_LABEL: Record<string, string> = {
  pipeline: 'Olay hattı',
  opensearch: 'OpenSearch',
  postgres: 'PostgreSQL',
  redis: 'Redis',
  mimari: 'Mimari',
}

const LOAD_LABEL: Record<string, { label: string; cls: string }> = {
  bosta:         { label: 'Boşta',          cls: 'text-emerald-400' },
  dusuk:         { label: 'Düşük yük',      cls: 'text-emerald-400' },
  orta:          { label: 'Orta yük',       cls: 'text-sky-400' },
  yuksek:        { label: 'Yüksek yük',     cls: 'text-amber-400' },
  kritik:        { label: 'Kritik yük',     cls: 'text-red-400' },
  kapali:        { label: 'Kapalı',         cls: 'text-gray-500' },
  erisilemiyor:  { label: 'Erişilemiyor',   cls: 'text-red-400' },
}

/* ── Küçük bileşenler ───────────────────────────────────────────────── */

function VerdictBadge({ level }: { level: AssessmentLevel }) {
  const m = LEVEL_META[level] ?? LEVEL_META.info
  const text = level === 'ok' ? 'Sistem sağlıklı'
    : level === 'info' ? 'Dikkat edilecek not var'
    : level === 'warn' ? 'İyileştirme gerekiyor'
    : 'Kritik bulgu var'
  return (
    <span className={`inline-flex items-center gap-2 px-3 py-1 rounded-full border text-sm font-medium ${m.border} ${m.bg} ${m.text}`}>
      <span className={`w-2 h-2 rounded-full ${m.dot} ${level === 'ok' ? 'animate-pulse' : ''}`} />
      {text}
    </span>
  )
}

function StatTile({ icon: Icon, label, value, unit, sub, tone = 'text-white' }: {
  icon: React.ElementType; label: string; value: string; unit?: string; sub?: string; tone?: string
}) {
  return (
    <div className="card">
      <div className="flex items-center gap-2 mb-2">
        <Icon className="w-4 h-4 text-blue-400 shrink-0" />
        <p className="text-xs text-gray-500 truncate">{label}</p>
      </div>
      <p className={`text-2xl font-bold tabular ${tone}`}>
        {value}
        {unit && <span className="text-sm font-normal text-gray-500 ml-1">{unit}</span>}
      </p>
      {sub && <p className="text-xs text-gray-600 mt-1 leading-snug">{sub}</p>}
    </div>
  )
}

/** Doluluk çubuğu — eşiklere göre renk değiştirir. */
function Meter({ pct, warn = 60, crit = 85 }: { pct: number; warn?: number; crit?: number }) {
  const p = Math.max(0, Math.min(100, pct))
  const color = p >= crit ? 'bg-red-500' : p >= warn ? 'bg-amber-500' : 'bg-emerald-500'
  return (
    <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--s3)' }}>
      <div className={`h-full rounded-full transition-all ${color}`} style={{ width: `${Math.max(p, 0.6)}%` }} />
    </div>
  )
}

function KV({ label, value, tone }: { label: string; value: React.ReactNode; tone?: string }) {
  return (
    <div className="flex items-center justify-between gap-3 py-1.5" style={{ borderBottom: '1px solid var(--line-soft)' }}>
      <span className="text-xs text-gray-500 shrink-0">{label}</span>
      <span className={`text-sm tabular text-right ${tone ?? 'text-gray-300'}`}>{value}</span>
    </div>
  )
}

function SectionTitle({ icon: Icon, children, right, color = 'text-blue-400' }: {
  icon: React.ElementType; children: React.ReactNode; right?: React.ReactNode; color?: string
}) {
  return (
    <div className="flex items-center justify-between mb-3 gap-3">
      <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
        <Icon className={`w-4 h-4 ${color}`} />
        {children}
      </h2>
      {right}
    </div>
  )
}

type TooltipEntry = { dataKey?: string | number; name?: string; value?: number; color?: string }

/** Recharts `content` prop'una eleman olarak verilir; eksik alanları recharts doldurur. */
function ChartTooltip({ active, payload, label, unit }: {
  active?: boolean
  payload?: TooltipEntry[]
  label?: string | number
  unit?: Record<string, string>
}) {
  if (!active || !payload?.length) return null
  return (
    <div className="rounded-lg px-3 py-2 text-xs" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
      <p className="text-gray-500 mb-1">{label}</p>
      {payload.map(p => (
        <p key={String(p.dataKey)} className="tabular" style={{ color: p.color }}>
          {p.name}: {fmtRate(p.value)}{unit?.[String(p.dataKey)] ?? ''}
        </p>
      ))}
    </div>
  )
}

/* ── Değerlendirme kartı ────────────────────────────────────────────── */

function AssessmentCard({ a }: { a: Assessment }) {
  const m = LEVEL_META[a.level] ?? LEVEL_META.info
  const { Icon } = m
  return (
    <div className={`rounded-xl border p-4 ${m.border} ${m.bg}`}>
      <div className="flex items-start gap-3">
        <Icon className={`w-4 h-4 mt-0.5 shrink-0 ${m.text}`} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap mb-1.5">
            <p className="font-semibold text-gray-100 text-sm">{a.title}</p>
            <span className="chip text-[10px]">{AREA_LABEL[a.area] ?? a.area}</span>
          </div>
          <p className="text-sm text-gray-400 leading-relaxed">{a.finding}</p>
          <div className="flex items-start gap-1.5 mt-2">
            <ArrowRight className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${m.text}`} />
            <p className="text-sm text-gray-300 leading-relaxed">{a.action}</p>
          </div>
          {a.metric && (
            <p className="mt-2 text-[11px] text-gray-600 font-mono tabular break-words">{a.metric}</p>
          )}
        </div>
      </div>
    </div>
  )
}

/* ── Sayfa ──────────────────────────────────────────────────────────── */

export default function Performance() {
  const [onlyIssues, setOnlyIssues] = useState(false)
  const { data, isLoading, isError, refetch, isFetching, dataUpdatedAt } = useQuery<PerformanceReport>({
    queryKey: ['performance'],
    queryFn: () => performanceAPI.report().then(r => r.data),
    refetchInterval: 15_000,
  })

  if (isLoading) return (
    <div className="flex items-center justify-center h-full text-gray-500">
      <div className="w-6 h-6 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mr-3" />
      Performans verisi toplanıyor...
    </div>
  )

  if (isError || !data) return (
    <div className="p-6">
      <div className="card border-red-700/50">
        <p className="text-red-400 text-sm">Performans verisi alınamadı. Bu ekran yalnızca yönetici yetkisiyle görüntülenebilir.</p>
      </div>
    </div>
  )

  const { ingest, pipeline, opensearch: os, postgres: pg, redis } = data
  const history = data.history ?? []
  const nodes = os.nodes ?? []

  const chartData = history.map((s: PerfSample) => ({
    t: clockLabel(s.t),
    islenen: Number(s.processed_per_sec.toFixed(2)),
    kuyruk: s.queue_depth,
    indeks: Number(s.os_index_per_sec.toFixed(2)),
    gecikme: Number(s.os_index_latency_ms.toFixed(1)),
    heap: s.os_heap_pct,
  }))

  const issues = data.assessments.filter(a => a.level === 'warn' || a.level === 'critical')
  const shown = onlyIssues ? issues : data.assessments
  const load = LOAD_LABEL[os.load_level] ?? { label: os.load_level, cls: 'text-gray-400' }

  return (
    <div className="p-6 space-y-4">
      {/* Başlık */}
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2">
            <Gauge className="w-5 h-5 text-blue-400" />
            Performans ve Kapasite
          </h1>
          <p className="text-gray-500 text-sm mt-0.5">
            {data.sample_interval_seconds} sn çözünürlük · {history.length} örnek
            {data.history_span_seconds > 0 && ` (son ${fmtDuration(data.history_span_seconds)})`} ·
            {' '}güncelleme {formatDistanceToNow(new Date(dataUpdatedAt), { addSuffix: true, locale: tr })}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <VerdictBadge level={data.verdict} />
          <button onClick={() => refetch()} className="btn-ghost" title="Yenile">
            <RefreshCw className={`w-4 h-4 ${isFetching ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Özet göstergeler */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatTile
          icon={Zap} label="Olay giriş hızı"
          value={fmtRate(ingest.eps_5m)} unit="olay/sn"
          sub={`Son 24 saatte ${fmtInt(ingest.events_24h)} olay · ${fmtInt(ingest.active_agents)} aktif ajan`}
        />
        <StatTile
          icon={Cpu} label="İşleme kuyruğu"
          value={fmtInt(pipeline.queue_depth)} unit="bekleyen"
          tone={pipeline.queue_depth > 10000 ? 'text-red-400' : pipeline.queue_depth > 500 ? 'text-amber-400' : 'text-white'}
          sub={`${pipeline.workers} worker · ${fmtRate(pipeline.throughput_avg_1h)} olay/sn (tepe ${fmtRate(pipeline.throughput_peak_1h)})`}
        />
        <StatTile
          icon={Cloud} label="OpenSearch yoğunluğu"
          value={load.label} tone={load.cls}
          sub={os.enabled && os.reachable
            ? `${fmtRate(os.index_per_sec)} belge/sn indeksleme · ${fmtRate(os.index_latency_ms)} ms gecikme`
            : os.enabled ? 'Kümeye erişilemiyor' : 'OPENSEARCH_URL tanımlı değil'}
        />
        <StatTile
          icon={Layers} label="Shard doluluğu"
          value={os.enabled && os.index.exists ? fmtPct(os.shard.fill_percent) : '—'}
          tone={os.shard.verdict === 'critical' ? 'text-red-400' : os.shard.verdict === 'watch' ? 'text-amber-400' : 'text-white'}
          sub={os.enabled && os.index.exists
            ? `Shard başına ${fmtBytes(os.shard.bytes_per_shard)} / ${fmtBytes(os.limits.shard_size_soft_limit_bytes)}`
            : 'İndeks bulunamadı'}
        />
      </div>

      {/* Değerlendirme — ekranın asıl amacı */}
      <div className="card">
        <SectionTitle icon={Gauge} color="text-amber-400" right={
          <div className="flex items-center gap-2">
            <span className="text-xs text-gray-600">
              {issues.length > 0 ? `${issues.length} bulgu` : 'bulgu yok'}
            </span>
            <button
              onClick={() => setOnlyIssues(v => !v)}
              className={`text-xs px-2.5 py-1 rounded-lg border transition-colors ${
                onlyIssues ? 'border-amber-500/40 bg-amber-500/10 text-amber-400' : 'border-transparent text-gray-500 hover:text-gray-300'
              }`}
            >
              Yalnızca bulgular
            </button>
          </div>
        }>
          Değerlendirme
        </SectionTitle>
        {shown.length === 0 ? (
          <p className="text-sm text-gray-500 py-4 text-center">
            Bu başlıkta bulgu yok — sistem ölçülen tüm eşiklerin altında çalışıyor.
          </p>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            {shown.map(a => <AssessmentCard key={a.id} a={a} />)}
          </div>
        )}
      </div>

      {/* Grafikler */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
        <div className="card">
          <SectionTitle icon={Cpu} color="text-emerald-400" right={
            <span className="text-xs text-gray-600">işleme hızı · kuyruk derinliği</span>
          }>
            Olay hattı
          </SectionTitle>
          {chartData.length < 2 ? (
            <EmptyChart interval={data.sample_interval_seconds} />
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <ComposedChart data={chartData} margin={{ top: 4, right: 4, left: -22, bottom: 0 }}>
                <defs>
                  <linearGradient id="gProc" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22c55e" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="#22c55e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#1f2733" vertical={false} />
                <XAxis dataKey="t" tick={{ fill: '#5b6577', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={40} />
                <YAxis yAxisId="l" tick={{ fill: '#5b6577', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis yAxisId="r" orientation="right" tick={{ fill: '#5b6577', fontSize: 10 }} axisLine={false} tickLine={false} width={38} />
                <Tooltip content={<ChartTooltip unit={{ islenen: ' olay/sn', kuyruk: ' bekleyen' }} />} />
                <Area yAxisId="l" type="monotone" dataKey="islenen" name="İşlenen" stroke="#22c55e" fill="url(#gProc)" strokeWidth={2} />
                <Line yAxisId="r" type="monotone" dataKey="kuyruk" name="Kuyruk" stroke="#f59e0b" strokeWidth={1.5} dot={false} />
              </ComposedChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="card">
          <SectionTitle icon={Cloud} color="text-sky-400" right={
            <span className="text-xs text-gray-600">indeksleme hızı · gecikme</span>
          }>
            OpenSearch yükü
          </SectionTitle>
          {!os.enabled ? (
            <p className="text-sm text-gray-600 py-16 text-center">OpenSearch yapılandırılmamış.</p>
          ) : chartData.length < 2 ? (
            <EmptyChart interval={data.sample_interval_seconds} />
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <ComposedChart data={chartData} margin={{ top: 4, right: 4, left: -22, bottom: 0 }}>
                <defs>
                  <linearGradient id="gIdx" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#1f2733" vertical={false} />
                <XAxis dataKey="t" tick={{ fill: '#5b6577', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={40} />
                <YAxis yAxisId="l" tick={{ fill: '#5b6577', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis yAxisId="r" orientation="right" tick={{ fill: '#5b6577', fontSize: 10 }} axisLine={false} tickLine={false} width={38} />
                <Tooltip content={<ChartTooltip unit={{ indeks: ' belge/sn', gecikme: ' ms', heap: '%' }} />} />
                <Area yAxisId="l" type="monotone" dataKey="indeks" name="İndeksleme" stroke="#38bdf8" fill="url(#gIdx)" strokeWidth={2} />
                <Line yAxisId="r" type="monotone" dataKey="gecikme" name="Gecikme" stroke="#a78bfa" strokeWidth={1.5} dot={false} />
                <Line yAxisId="r" type="monotone" dataKey="heap" name="JVM heap" stroke="#f472b6" strokeWidth={1.5} dot={false} strokeDasharray="3 3" />
              </ComposedChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* OpenSearch detayı */}
      {os.enabled && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
          {/* Küme + indeks */}
          <div className="card xl:col-span-2">
            <SectionTitle icon={Cloud} color="text-sky-400" right={
              <span className={`chip text-[10px] ${
                os.cluster.status === 'green' ? 'text-emerald-400' :
                os.cluster.status === 'yellow' ? 'text-amber-400' : 'text-red-400'
              }`}>
                küme: {os.cluster.status || 'bilinmiyor'}
              </span>
            }>
              Küme ve indeks · <span className="font-mono text-gray-500">{os.index_name}</span>
            </SectionTitle>

            {!os.reachable ? (
              <p className="text-sm text-red-400 py-4">Kümeye erişilemiyor: {os.error}</p>
            ) : (
              <>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
                  {[
                    { label: 'Düğüm', value: fmtInt(os.cluster.nodes), sub: `${fmtInt(os.cluster.data_nodes)} veri düğümü` },
                    { label: 'Aktif shard', value: fmtInt(os.cluster.active_shards), sub: `${fmtInt(os.cluster.active_primary_shards)} primary` },
                    { label: 'Atanmamış', value: fmtInt(os.cluster.unassigned_shards), sub: fmtPct(os.cluster.active_shards_percent) + ' aktif' },
                    { label: 'Bekleyen görev', value: fmtInt(os.cluster.pending_tasks), sub: `${fmtInt(os.cluster.task_max_waiting_ms)} ms bekleme` },
                  ].map(s => (
                    <div key={s.label} className="rounded-lg px-3 py-2" style={{ background: 'var(--s1)' }}>
                      <p className="text-lg font-bold text-gray-200 tabular">{s.value}</p>
                      <p className="text-xs text-gray-500">{s.label}</p>
                      <p className="text-[10px] text-gray-600 mt-0.5">{s.sub}</p>
                    </div>
                  ))}
                </div>

                {/* Shard doluluğu — "shardlar dolu mu?" */}
                <div className="rounded-lg p-3 mb-4" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
                  <div className="flex items-center justify-between mb-2">
                    <p className="text-xs font-medium text-gray-400">Shard doluluğu ({fmtInt(os.shard.shard_count)} shard)</p>
                    {os.days_to_shard_full > 0 && (
                      <span className="text-[11px] text-gray-600">
                        50 GB sınırına ~{fmtDuration(os.days_to_shard_full * 86400)}
                      </span>
                    )}
                  </div>
                  <div className="space-y-2.5">
                    <div>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-gray-500">Boyut · shard başına {fmtBytes(os.shard.bytes_per_shard)}</span>
                        <span className="text-gray-400 tabular">{fmtPct(os.shard.size_percent)} / {fmtBytes(os.limits.shard_size_soft_limit_bytes)}</span>
                      </div>
                      <Meter pct={os.shard.size_percent} />
                    </div>
                    <div>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="text-gray-500">Belge · shard başına {fmtInt(os.shard.docs_per_shard)}</span>
                        <span className="text-gray-400 tabular">{fmtPct(os.shard.docs_percent, 4)} / 2,1 milyar</span>
                      </div>
                      <Meter pct={os.shard.docs_percent} />
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6">
                  <KV label="Belge sayısı" value={fmtInt(os.index.docs)} />
                  <KV label="İndeks boyutu" value={fmtBytes(os.index.store_bytes)} />
                  <KV label="Silinmiş belge" value={fmtInt(os.index.docs_deleted)} />
                  <KV label="Belge başına" value={fmtBytes(os.shard.bytes_per_doc)} />
                  <KV label="Shard / replika" value={`${fmtInt(os.index.primary_shards)} / ${fmtInt(os.index.replicas)}`}
                      tone={os.index.replicas === 0 ? 'text-amber-400' : undefined} />
                  <KV label="Segment" value={fmtInt(os.index.segments)} />
                  <KV label="Arama hızı" value={`${fmtRate(os.query_per_sec)} sorgu/sn`} />
                  <KV label="Arama gecikmesi" value={`${fmtRate(os.query_latency_ms)} ms`} />
                </div>
              </>
            )}
          </div>

          {/* Arama kopyası tutarlılığı — Filebeat sorusunun sayısal tarafı */}
          <div className="card">
            <SectionTitle icon={Search} color="text-violet-400">Arama kopyası tutarlılığı</SectionTitle>
            <div className="text-center py-2 mb-3">
              <p className={`text-3xl font-bold tabular ${
                os.drift.coverage_pct >= 99.9 ? 'text-emerald-400' :
                os.drift.coverage_pct >= 95 ? 'text-amber-400' : 'text-red-400'
              }`}>
                {fmtPct(os.drift.coverage_pct, 2)}
              </p>
              <p className="text-xs text-gray-500 mt-1">
                PostgreSQL'deki olayların arama indeksinde karşılanma oranı
              </p>
            </div>
            <KV label="PostgreSQL olay" value={`${fmtInt(os.drift.pg_events)}${os.drift.pg_exact ? '' : ' ≈'}`} />
            <KV label="OpenSearch belge" value={fmtInt(os.drift.os_docs)} />
            <KV label="İndekste eksik" value={fmtInt(os.drift.missing_in_os)}
                tone={os.drift.missing_in_os > 0 ? 'text-red-400' : 'text-gray-300'} />
            <KV label="İndekste fazla" value={fmtInt(os.drift.stale_in_os)}
                tone={os.drift.stale_in_os > 0 ? 'text-amber-400' : 'text-gray-300'} />
            <KV label="İlk deneme hatası" value={fmtInt(pipeline.index_failed_total)}
                tone={pipeline.index_failed_total > 0 ? 'text-amber-400' : 'text-gray-300'} />
            <KV label="Yeniden denemede kurtarılan" value={fmtInt(pipeline.index_recovered_total)}
                tone={pipeline.index_recovered_total > 0 ? 'text-emerald-400' : 'text-gray-300'} />
            <KV label="Yeniden deneme bekleyen" value={fmtInt(pipeline.index_retry_depth)}
                tone={pipeline.index_retry_depth > 0 ? 'text-sky-400' : 'text-gray-300'} />
            <KV label="Kalıcı başarısız" value={fmtInt(pipeline.index_dead_depth)}
                tone={pipeline.index_dead_depth > 0 ? 'text-red-400' : 'text-gray-300'} />
            <KV label="Saklama süresi" value={os.drift.retention_days > 0 ? `${fmtInt(os.drift.retention_days)} gün` : 'tanımsız'} />

            {pipeline.index_dead_depth > 0 && <IndexRequeueButton />}

            <p className="text-[11px] text-gray-600 mt-3 leading-relaxed">
              İndeksleme hataları 30 sn'den 30 dk'ya açılan aralıklarla yeniden denenir.
              Eksik belgeler kalıcı kaybı, fazla belgeler saklama süpürmesinin
              indekse henüz ulaşmadığını gösterir.
            </p>
          </div>
        </div>
      )}

      {/* Düğümler */}
      {os.enabled && nodes.length > 0 && (
        <div className="card">
          <SectionTitle icon={Server} color="text-sky-400">OpenSearch düğümleri</SectionTitle>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {nodes.map(n => (
              <div key={n.name} className="rounded-lg p-3" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
                <div className="flex items-center justify-between mb-3">
                  <p className="text-sm font-medium text-gray-200 truncate">{n.name}</p>
                  {n.watermark !== 'ok' && (
                    <span className={`chip text-[10px] ${n.watermark === 'flood' ? 'text-red-400' : 'text-amber-400'}`}>
                      disk {n.watermark}
                    </span>
                  )}
                </div>
                <div className="space-y-2.5">
                  <NodeBar label="JVM heap" pct={n.heap_used_percent} warn={75} crit={85}
                           detail={`${fmtBytes(n.heap_used_bytes)} / ${fmtBytes(n.heap_max_bytes)}`} />
                  <NodeBar label="CPU" pct={n.cpu_percent} warn={60} crit={85}
                           detail={`yük ${n.load_1m.toFixed(2).replace('.', ',')}`} />
                  <NodeBar label="Disk" pct={n.disk_used_percent} warn={85} crit={90}
                           detail={`${fmtBytes(n.disk_free_bytes)} boş`} />
                </div>
                <div className="grid grid-cols-3 gap-2 mt-3 text-center">
                  {[
                    { l: 'yazma kuyruğu', v: fmtInt(n.write_queue), bad: n.write_queue > 50 },
                    { l: 'yazma reddi', v: fmtInt(n.write_rejected), bad: n.write_rejected > 0 },
                    { l: 'segment', v: fmtInt(n.segments), bad: false },
                  ].map(x => (
                    <div key={x.l}>
                      <p className={`text-sm font-semibold tabular ${x.bad ? 'text-red-400' : 'text-gray-300'}`}>{x.v}</p>
                      <p className="text-[10px] text-gray-600">{x.l}</p>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Depolama + kuyruk */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <div className="card">
          <SectionTitle icon={Database} color="text-emerald-400">PostgreSQL</SectionTitle>
          <KV label="Veritabanı boyutu" value={fmtBytes(pg.database_bytes)} />
          <KV label="Olay tablosu" value={`${fmtBytes(pg.events_bytes)} · ${fmtInt(pg.events_rows)}${pg.events_rows_exact ? '' : ' ≈'} satır`} />
          <KV label="Alarm tablosu" value={`${fmtBytes(pg.alerts_bytes)} · ${fmtInt(pg.alerts_rows)} satır`} />
          <KV label="Olay başına" value={fmtBytes(pg.bytes_per_event)} />
          <KV label="Önbellek isabeti" value={fmtPct(pg.cache_hit_pct)}
              tone={pg.cache_hit_pct < 95 ? 'text-amber-400' : 'text-emerald-400'} />
          <KV label="Bağlantı" value={`${fmtInt(pg.connections)} / ${fmtInt(pg.max_connections)}`} />
          <KV label="Havuz" value={`açık ${fmtInt(pg.pool_open)} · kullanımda ${fmtInt(pg.pool_in_use)} · boşta ${fmtInt(pg.pool_idle)}`} />
          {ingest.oldest_event_at && (
            <KV label="En eski olay" value={formatDistanceToNow(new Date(ingest.oldest_event_at), { addSuffix: true, locale: tr })} />
          )}
        </div>

        <div className="card">
          <SectionTitle icon={HardDrive} color="text-red-400">Redis kuyruğu</SectionTitle>
          {!redis.available ? (
            <p className="text-sm text-gray-600 py-6 text-center">Redis bilgisi alınamadı.</p>
          ) : (
            <>
              <KV label="Bellek kullanımı" value={redis.max_memory_bytes > 0
                ? `${fmtBytes(redis.used_memory_bytes)} / ${fmtBytes(redis.max_memory_bytes)}`
                : `${fmtBytes(redis.used_memory_bytes)} (sınırsız)`} />
              <KV label="Parçalanma oranı" value={redis.fragmentation_ratio.toFixed(2).replace('.', ',')} />
              <KV label="İşlem hızı" value={`${fmtInt(redis.ops_per_sec)} ops/sn`} />
              <KV label="İsabet oranı" value={fmtPct(redis.hit_rate_pct)} />
              <KV label="Düşürme politikası" value={redis.maxmemory_policy || 'okunamadı'}
                  tone={redis.maxmemory_policy && redis.maxmemory_policy !== 'noeviction' ? 'text-red-400' : 'text-gray-300'} />
              <KV label="Düşürülen anahtar" value={fmtInt(redis.evicted_keys)}
                  tone={redis.evicted_keys > 0 ? 'text-red-400' : 'text-gray-300'} />
              <KV label="İstemci" value={`${fmtInt(redis.connected_clients)} bağlı · ${fmtInt(redis.blocked_clients)} bekleyen`} />
              <KV label="Bekleyen olay" value={fmtInt(pipeline.queue_depth)}
                  tone={pipeline.queue_depth > 500 ? 'text-amber-400' : 'text-gray-300'} />
              <KV label="Dead-letter" value={fmtInt(pipeline.dead_letter)}
                  tone={pipeline.dead_letter > 0 ? 'text-amber-400' : 'text-gray-300'} />
            </>
          )}
        </div>

        <div className="card">
          <SectionTitle icon={Boxes} color="text-amber-400">Worker havuzu</SectionTitle>
          <KV label="Worker sayısı" value={fmtInt(pipeline.workers)} />
          <KV label="Anlık verim" value={`${fmtRate(pipeline.throughput_now)} olay/sn`} />
          <KV label="Saatlik ortalama" value={`${fmtRate(pipeline.throughput_avg_1h)} olay/sn`} />
          <KV label="Saatlik tepe" value={`${fmtRate(pipeline.throughput_peak_1h)} olay/sn`} />
          <KV label="Kuyruk eğilimi" value={
            pipeline.queue_slope_per_sec > 0.01 ? `+${fmtRate(pipeline.queue_slope_per_sec)}/sn (birikiyor)`
            : pipeline.queue_slope_per_sec < -0.01 ? `${fmtRate(pipeline.queue_slope_per_sec)}/sn (eriyor)`
            : 'sabit'
          } tone={pipeline.queue_slope_per_sec > 0.2 ? 'text-amber-400' : 'text-gray-300'} />
          {pipeline.backlog_eta_sec > 0 && (
            <KV label="Kuyruk erime süresi" value={fmtDuration(pipeline.backlog_eta_sec)} />
          )}
          <KV label="İşlenen (toplam)" value={fmtInt(pipeline.processed_total)} />
          <KV label="Hata / yeniden deneme" value={`${fmtInt(pipeline.failed_total)} / ${fmtInt(pipeline.retried_total)}`}
              tone={pipeline.failed_total > 0 ? 'text-amber-400' : 'text-gray-300'} />
          <KV label="İndekslenen" value={fmtInt(pipeline.indexed_total)} />
          <KV label="Sunucu çalışma süresi" value={fmtUptime(pipeline.uptime_seconds)} />
          <KV label="Goroutine" value={fmtInt(data.server_goroutines)} />
        </div>
      </div>
    </div>
  )
}

/** Kalıcı olarak indekslenemeyen olayları yeniden deneme takvimine alır. */
function IndexRequeueButton() {
  const qc = useQueryClient()
  const requeue = useMutation({
    mutationFn: () => eventsAPI.requeueIndexDeadLetter().then(r => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['performance'] }),
  })
  return (
    <div className="mt-3">
      <button onClick={() => requeue.mutate()} disabled={requeue.isPending} className="btn-ghost text-xs w-full">
        <RefreshCw className={`w-3.5 h-3.5 ${requeue.isPending ? 'animate-spin' : ''}`} />
        Yeniden indekslemeyi dene
      </button>
      {requeue.isError && <p className="mt-1 text-xs text-red-400">Yeniden kuyruğa alma başarısız oldu.</p>}
      {requeue.isSuccess && (
        <p className="mt-1 text-xs text-emerald-400">{fmtInt(requeue.data.requeued)} olay yeniden takvime alındı.</p>
      )}
    </div>
  )
}

function NodeBar({ label, pct, warn, crit, detail }: {
  label: string; pct: number; warn: number; crit: number; detail: string
}) {
  const tone = pct >= crit ? 'text-red-400' : pct >= warn ? 'text-amber-400' : 'text-gray-400'
  return (
    <div>
      <div className="flex items-center justify-between text-xs mb-1">
        <span className="text-gray-500">{label}</span>
        <span className={`tabular ${tone}`}>{fmtPct(pct, 0)} <span className="text-gray-600">· {detail}</span></span>
      </div>
      <Meter pct={pct} warn={warn} crit={crit} />
    </div>
  )
}

function EmptyChart({ interval }: { interval: number }) {
  return (
    <div className="h-[200px] flex flex-col items-center justify-center text-center gap-1">
      <p className="text-sm text-gray-600">Grafik için yeterli örnek yok</p>
      <p className="text-xs text-gray-700">
        Sunucu {interval} saniyede bir örnek alıyor; birkaç tur sonra eğilim görünür olacak.
      </p>
    </div>
  )
}
