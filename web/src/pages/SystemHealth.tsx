import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Server, Database, Cloud, Cpu, Activity,
  CheckCircle2, AlertTriangle, XCircle, MinusCircle, RefreshCw, Inbox,
} from 'lucide-react'
import { systemHealthAPI, eventsAPI, type SystemHealth } from '../api/client'
import { formatDistanceToNow } from 'date-fns'
import { tr } from 'date-fns/locale'
import { useAuth } from '../hooks/useAuth'

const COMPONENT_META: Record<string, { label: string; icon: React.ElementType }> = {
  database:    { label: 'PostgreSQL',  icon: Database },
  redis:       { label: 'Redis Cache',  icon: Server },
  opensearch:  { label: 'OpenSearch',   icon: Cloud },
  worker_pool: { label: 'Worker Pool',  icon: Cpu },
}

function StatusIcon({ status }: { status: string }) {
  switch (status) {
    case 'ok':       return <CheckCircle2 className="w-5 h-5 text-green-500" />
    case 'error':    return <XCircle className="w-5 h-5 text-red-500" />
    case 'disabled': return <MinusCircle className="w-5 h-5 text-gray-600" />
    default:         return <AlertTriangle className="w-5 h-5 text-yellow-500" />
  }
}

function OverallBadge({ status }: { status: string }) {
  const cfg: Record<string, { cls: string; label: string }> = {
    ok:        { cls: 'bg-green-900/30 border-green-700 text-green-400', label: 'Sağlıklı' },
    degraded:  { cls: 'bg-yellow-900/30 border-yellow-700 text-yellow-400', label: 'Düşük Performans' },
    unhealthy: { cls: 'bg-red-900/30 border-red-700 text-red-400', label: 'Hatalı' },
  }
  const c = cfg[status] ?? cfg.unhealthy
  return (
    <span className={`inline-flex items-center gap-2 px-3 py-1 rounded-full border text-sm font-medium ${c.cls}`}>
      <span className={`w-2 h-2 rounded-full ${status === 'ok' ? 'bg-green-500 animate-pulse' : status === 'degraded' ? 'bg-yellow-500' : 'bg-red-500'}`} />
      {c.label}
    </span>
  )
}

function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d > 0) return `${d}g ${h}s`
  if (h > 0) return `${h}s ${m}d`
  return `${m}d`
}

function DeadLetterCard() {
  const { role } = useAuth()
  const qc = useQueryClient()
  const { data } = useQuery({
    queryKey: ['dead-letter'],
    queryFn: () => eventsAPI.deadLetter().then(r => r.data),
    refetchInterval: 15_000,
  })
  const requeue = useMutation({
    mutationFn: () => eventsAPI.requeueDeadLetter().then(r => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['dead-letter'] }),
  })

  if (!data?.available) return null
  const depth = data.depth

  return (
    <div className="card flex items-start gap-3">
      <div className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${depth > 0 ? 'bg-amber-500/20' : 'bg-gray-800'}`}>
        <Inbox className={`w-5 h-5 ${depth > 0 ? 'text-amber-400' : 'text-blue-400'}`} />
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 mb-1">
          <p className="font-medium text-gray-200">İşlenemeyen Olaylar (Dead-Letter)</p>
          {depth > 0
            ? <AlertTriangle className="w-5 h-5 text-yellow-500" />
            : <CheckCircle2 className="w-5 h-5 text-green-500" />}
        </div>
        <p className="text-xs text-gray-500">
          {depth > 0
            ? `${depth} olay tüm denemelere rağmen işlenemedi. Sorun (örn. veritabanı kesintisi) giderildiyse yeniden kuyruğa alın.`
            : 'Bekleyen hatalı olay yok.'}
        </p>
        {requeue.isError && (
          <p className="mt-1 text-xs text-red-400">Yeniden kuyruğa alma başarısız oldu.</p>
        )}
        {requeue.isSuccess && requeue.data.requeued > 0 && (
          <p className="mt-1 text-xs text-green-400">{requeue.data.requeued} olay yeniden kuyruğa alındı.</p>
        )}
      </div>
      {depth > 0 && role === 'admin' && (
        <button
          onClick={() => requeue.mutate()}
          disabled={requeue.isPending}
          className="btn-ghost text-xs shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${requeue.isPending ? 'animate-spin' : ''}`} />
          Yeniden Kuyruğa Al
        </button>
      )}
    </div>
  )
}

export default function SystemHealth() {
  const { data, isLoading, refetch, dataUpdatedAt } = useQuery<SystemHealth>({
    queryKey: ['system-health'],
    queryFn: () => systemHealthAPI.detailed().then(r => r.data),
    refetchInterval: 15_000,
  })

  if (isLoading) return (
    <div className="flex items-center justify-center h-full text-gray-500">
      <div className="w-6 h-6 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mr-3" />
      Sistem durumu yükleniyor...
    </div>
  )

  if (!data) return (
    <div className="p-6">
      <div className="card border-red-700/50 bg-red-900/20">
        <p className="text-red-400 text-sm">Sistem sağlık verisi alınamadı.</p>
      </div>
    </div>
  )

  const checks = Object.entries(data.checks)

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white">Sistem Sağlığı</h1>
          <p className="text-gray-500 text-sm mt-0.5">
            v{data.version} {data.build_commit && `· ${data.build_commit}`} ·
            uptime {formatUptime(data.uptime_seconds)} ·
            son güncelleme {formatDistanceToNow(new Date(dataUpdatedAt), { addSuffix: true, locale: tr })}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <OverallBadge status={data.status} />
          <button onClick={() => refetch()} className="btn-ghost"><RefreshCw className="w-4 h-4" /></button>
        </div>
      </div>

      {}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {checks.map(([name, check]) => {
          const meta = COMPONENT_META[name] ?? { label: name, icon: Server }
          const Icon = meta.icon
          return (
            <div key={name} className="card flex items-start gap-3">
              <div className="w-10 h-10 rounded-xl bg-gray-800 flex items-center justify-center shrink-0">
                <Icon className="w-5 h-5 text-blue-400" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-1">
                  <p className="font-medium text-gray-200">{meta.label}</p>
                  <StatusIcon status={check.status} />
                </div>
                <div className="flex items-center gap-3 text-xs">
                  {check.status === 'disabled' && <span className="text-gray-600">Devre dışı</span>}
                  {check.latency_ms !== undefined && (
                    <span className="text-gray-500">
                      <span className="text-gray-600">latency</span> {check.latency_ms} ms
                    </span>
                  )}
                  {check.detail && <span className="text-gray-500 font-mono">{check.detail}</span>}
                </div>
                {check.error && (
                  <p className="mt-1 text-xs text-red-400 break-all">{check.error}</p>
                )}
              </div>
            </div>
          )
        })}
      </div>

      <DeadLetterCard />

      {}
      <div className="card">
        <h2 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
          <Activity className="w-4 h-4 text-blue-400" />
          Ajan Durumu
        </h2>
        <div className="grid grid-cols-4 gap-3">
          {[
            { label: 'Kayıtlı',  value: data.agents.total,     color: 'text-gray-300' },
            { label: 'Aktif',    value: data.agents.active,    color: 'text-green-400' },
            { label: 'WS Bağlı', value: data.agents.connected, color: 'text-blue-400' },
            { label: 'Engelli',  value: data.agents.blocked,   color: 'text-red-400' },
          ].map(s => (
            <div key={s.label} className="bg-gray-800/50 rounded-lg px-3 py-2.5 text-center">
              <p className={`text-xl font-bold ${s.color}`}>{s.value}</p>
              <p className="text-xs text-gray-500">{s.label}</p>
            </div>
          ))}
        </div>
      </div>

      {}
      <div className="card">
        <h2 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-2">
          <Cpu className="w-4 h-4 text-purple-400" />
          Sunucu Runtime
        </h2>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-x-6 gap-y-2 text-sm">
          <Row label="Go Sürümü"      value={data.runtime.go_version} />
          <Row label="CPU"            value={`${data.runtime.num_cpu} core`} />
          <Row label="Goroutines"     value={data.runtime.goroutines.toLocaleString()} />
          <Row label="Heap Kullanımı" value={`${data.runtime.heap_alloc_mb} MB`} />
          <Row label="Heap Sistem"    value={`${data.runtime.heap_sys_mb} MB`} />
          <Row label="GC Sayısı"      value={data.runtime.gc_runs.toLocaleString()} />
        </div>
      </div>
    </div>
  )
}

function Row({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="flex items-center justify-between border-b border-gray-800/50 py-1.5">
      <span className="text-xs text-gray-500">{label}</span>
      <span className="text-sm text-gray-300 font-mono">{value}</span>
    </div>
  )
}
