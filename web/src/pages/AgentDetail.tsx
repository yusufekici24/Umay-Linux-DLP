import { useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeft, Circle, Cpu, HardDrive, MemoryStick, RotateCw, Power, Activity,
  Server, Shield, FileText, AlertTriangle, Users, Wifi, WifiOff, ShieldOff, ShieldCheck,
  FolderLock, RotateCcw, Trash2,
} from 'lucide-react'
import { agentsAPI, eventsAPI, groupsAPI, type AgentDetail as AgentDetailType, type DLPEvent, type AgentGroup, type QuarantineItem } from '../api/client'
import { formatDistanceToNow } from 'date-fns'
import { tr } from 'date-fns/locale'

interface HealthData {
  status?: string
  version?: string
  uptime_seconds?: number
  system?: {
    cpu_usage_pct?: number
    mem_total_mb?: number
    mem_used_mb?: number
    disk_total_mb?: number
    disk_free_mb?: number
    load_avg_1m?: number
  }
  monitors?: Record<string, string>
  reporter?: { sent_total?: number; events_queued?: number; buffer_size_mb?: number; online?: boolean }
  policy?: { version?: number; rules_count?: number }
  ocr_available?: boolean
}

export default function AgentDetail() {
  const { id = '' } = useParams()
  const qc = useQueryClient()
  const [toast, setToast] = useState<string | null>(null)

  const flash = (t: string) => { setToast(t); setTimeout(() => setToast(null), 4000) }

  const { data: detail, isLoading } = useQuery<AgentDetailType>({
    queryKey: ['agent-detail', id],
    queryFn: () => agentsAPI.get(id).then(r => r.data),
    refetchInterval: 15_000,
  })

  const { data: health } = useQuery({
    queryKey: ['agent-health', id],
    queryFn: () => agentsAPI.getHealth(id).then(r => r.data as { health_data?: HealthData }),
    refetchInterval: 15_000,
  })

  const { data: events = [] } = useQuery<DLPEvent[]>({
    queryKey: ['agent-events', id],
    queryFn: () => eventsAPI.list({ agent_id: id, limit: '25' }).then(r => r.data),
    refetchInterval: 20_000,
  })

  const { data: groups = [] } = useQuery<AgentGroup[]>({
    queryKey: ['groups'],
    queryFn: () => groupsAPI.list().then(r => r.data),
  })

  const { data: quarantine = [] } = useQuery<QuarantineItem[]>({
    queryKey: ['agent-quarantine', id],
    queryFn: () => agentsAPI.quarantineList(id).then(r => r.data),
    refetchInterval: 30_000,
  })

  const restart = useMutation({
    mutationFn: () => agentsAPI.restart(id),
    onSuccess: (r) => flash(r.data.delivered ? 'Yeniden başlatma komutu iletildi' : (r.data.message || 'Ajan bağlı değil')),
  })
  const reload = useMutation({
    mutationFn: () => agentsAPI.reload(id),
    onSuccess: (r) => flash(r.data.delivered ? 'Yapılandırma yeniden yükleme komutu iletildi' : (r.data.message || 'Ajan bağlı değil')),
  })
  const shutdown = useMutation({
    mutationFn: () => agentsAPI.shutdown(id),
    onSuccess: (r) => flash(r.data.delivered ? 'Durdurma komutu iletildi' : (r.data.message || 'Ajan bağlı değil')),
  })
  const assignGroup = useMutation({
    mutationFn: (groupId: number | null) => agentsAPI.assignGroup(id, groupId),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['agent-detail', id] }); flash('Grup ataması güncellendi') },
  })
  const revoke = useMutation({
    mutationFn: (reason: string) => agentsAPI.revoke(id, reason),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['agent-detail', id] }); flash('Sertifika iptal edildi — ajanın mTLS bağlantıları reddedilecek') },
    onError: () => flash('Sertifika iptal edilemedi'),
  })
  const unrevoke = useMutation({
    mutationFn: () => agentsAPI.unrevoke(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['agent-detail', id] }); flash('Sertifika iptali geri alındı') },
    onError: () => flash('İptal geri alınamadı'),
  })
  const qRestore = useMutation({
    mutationFn: (stored: string) => agentsAPI.quarantineRestore(id, stored),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['agent-quarantine', id] }); flash(r.data.delivered ? 'Geri alma komutu iletildi' : (r.data.message || 'Ajan bağlı değil')) },
    onError: () => flash('Geri alma komutu gönderilemedi'),
  })
  const qDelete = useMutation({
    mutationFn: (stored: string) => agentsAPI.quarantineDelete(id, stored),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['agent-quarantine', id] }); flash(r.data.delivered ? 'Kalıcı silme komutu iletildi' : (r.data.message || 'Ajan bağlı değil')) },
    onError: () => flash('Silme komutu gönderilemedi'),
  })

  if (isLoading || !detail) {
    return <div className="p-6 text-gray-500">Yükleniyor...</div>
  }

  const a = detail.agent
  const hd = health?.health_data
  const isOnline = a.status === 'active'
  const isBlocked = a.status === 'blocked'
  const isRevoked = a.status === 'revoked'
  const memPct = hd?.system?.mem_total_mb ? Math.round(((hd.system.mem_used_mb || 0) / hd.system.mem_total_mb) * 100) : 0
  const diskUsedPct = hd?.system?.disk_total_mb ? Math.round((1 - (hd.system.disk_free_mb || 0) / hd.system.disk_total_mb) * 100) : 0

  return (
    <div className="p-6 space-y-4">
      {}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Link to="/agents" className="btn-ghost p-2"><ArrowLeft className="w-4 h-4" /></Link>
          <div>
            <div className="flex items-center gap-2">
              <Circle className={`w-3 h-3 fill-current ${isRevoked ? 'text-red-600' : isBlocked ? 'text-red-500' : isOnline ? 'text-green-500' : 'text-gray-600'}`} />
              <h1 className="text-xl font-bold text-white">{a.hostname}</h1>
              {isOnline ? <Wifi className="w-4 h-4 text-green-500/70" /> : <WifiOff className="w-4 h-4 text-gray-700" />}
              <span className={`text-xs uppercase font-medium px-2 py-0.5 rounded ${
                isRevoked ? 'bg-red-950 text-red-400 border border-red-800' : isBlocked ? 'bg-red-900/40 text-red-400' : isOnline ? 'bg-green-900/40 text-green-400' : 'bg-gray-800 text-gray-400'}`}>
                {isRevoked ? 'İptalli' : isBlocked ? 'Engelli' : isOnline ? 'Aktif' : 'Pasif'}
              </span>
            </div>
            <p className="text-gray-500 text-xs mt-0.5 font-mono">{a.id}</p>
          </div>
        </div>
        <div className="flex gap-2">
          <button onClick={() => restart.mutate()} disabled={!isOnline} className="btn-ghost flex items-center gap-2 disabled:opacity-40">
            <RotateCw className="w-4 h-4 text-blue-400" /> Yeniden Başlat
          </button>
          <button onClick={() => reload.mutate()} disabled={!isOnline} className="btn-ghost flex items-center gap-2 disabled:opacity-40">
            <Activity className="w-4 h-4 text-cyan-400" /> Yapılandırmayı Yükle
          </button>
          <button onClick={() => { if (window.confirm('Ajan durdurulsun mu?')) shutdown.mutate() }} disabled={!isOnline} className="btn-ghost flex items-center gap-2 disabled:opacity-40">
            <Power className="w-4 h-4 text-amber-400" /> Durdur
          </button>
          {isRevoked ? (
            <button onClick={() => { if (window.confirm('Sertifika iptali geri alınsın mı? Ajan yeniden bağlanabilecek.')) unrevoke.mutate() }}
              className="btn-ghost flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-green-400" /> İptali Geri Al
            </button>
          ) : (
            <button onClick={() => { const reason = window.prompt('Sertifika iptal nedeni (örn. cihaz kayıp/çalındı):', ''); if (reason !== null) revoke.mutate(reason) }}
              className="btn-ghost flex items-center gap-2">
              <ShieldOff className="w-4 h-4 text-red-400" /> Sertifikayı İptal Et
            </button>
          )}
        </div>
      </div>

      {isRevoked && (
        <div className="card border-l-4 border-l-red-500">
          <p className="text-sm text-red-300 flex items-center gap-2">
            <ShieldOff className="w-4 h-4" /> Bu ajanın sertifikası <b>iptal edilmiş</b>. mTLS bağlantıları (8443) el sıkışmada reddediliyor.
          </p>
        </div>
      )}

      {toast && <div className="card border-l-4 border-l-blue-500"><p className="text-sm text-gray-200">{toast}</p></div>}

      {}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <InfoCard icon={<Server className="w-4 h-4 text-gray-400" />} label="IP Adresi" value={a.ip_address || '—'} mono />
        <InfoCard icon={<FileText className="w-4 h-4 text-gray-400" />} label="İşletim Sistemi" value={a.os_version || '—'} />
        <InfoCard icon={<Shield className="w-4 h-4 text-gray-400" />} label="Ajan Sürümü" value={`v${a.agent_version || '—'}`} mono />
        <div className="card">
          <div className="flex items-center gap-2 mb-1"><Users className="w-4 h-4 text-gray-400" /><span className="text-xs text-gray-500">Grup</span></div>
          <select
            value={a.group_id ?? ''}
            onChange={e => assignGroup.mutate(e.target.value ? Number(e.target.value) : null)}
            className="input text-sm py-1"
          >
            <option value="">(Gruba atanmamış)</option>
            {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        </div>
      </div>

      {}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatCard label="Toplam Olay" value={detail.total_events} color="text-blue-400" icon={<FileText className="w-5 h-5" />} />
        <StatCard label="Kritik Olay" value={detail.critical_events} color="text-red-400" icon={<AlertTriangle className="w-5 h-5" />} />
        <StatCard label="Gönderilen" value={hd?.reporter?.sent_total ?? '—'} color="text-green-400" icon={<Activity className="w-5 h-5" />} />
        <StatCard label="Politika Kuralı" value={hd?.policy?.rules_count ?? '—'} color="text-indigo-400" icon={<Shield className="w-5 h-5" />} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {}
        <div className="card">
          <h2 className="text-sm font-semibold text-gray-300 mb-3">Sistem Sağlığı</h2>
          {hd?.system ? (
            <div className="space-y-3">
              <Gauge icon={<Cpu className="w-4 h-4" />} label="CPU" pct={Math.round(hd.system.cpu_usage_pct || 0)} />
              <Gauge icon={<MemoryStick className="w-4 h-4" />} label="Bellek" pct={memPct} detail={`${hd.system.mem_used_mb || 0} / ${hd.system.mem_total_mb || 0} MB`} />
              <Gauge icon={<HardDrive className="w-4 h-4" />} label="Disk" pct={diskUsedPct} detail={`${Math.round((hd.system.disk_free_mb || 0) / 1024)} GB boş`} />
              <div className="text-xs text-gray-500 pt-1">
                Yük ort. (1dk): {hd.system.load_avg_1m?.toFixed(2) ?? '—'} ·
                Çalışma süresi: {hd.uptime_seconds ? Math.round(hd.uptime_seconds / 3600) + ' saat' : '—'}
              </div>
            </div>
          ) : (
            <p className="text-sm text-gray-600">Sağlık verisi henüz alınmadı.</p>
          )}
        </div>

        {}
        <div className="card">
          <h2 className="text-sm font-semibold text-gray-300 mb-3">İzleme Modülleri</h2>
          {hd?.monitors ? (
            <div className="grid grid-cols-2 gap-2">
              {Object.entries(hd.monitors).map(([name, status]) => (
                <div key={name} className="flex items-center justify-between bg-gray-900/40 rounded px-2.5 py-1.5">
                  <span className="text-xs text-gray-300 capitalize">{name}</span>
                  <span className={`text-[10px] uppercase font-medium px-1.5 py-0.5 rounded ${
                    status === 'ok' ? 'bg-green-900/40 text-green-400' :
                    status === 'disabled' ? 'bg-gray-800 text-gray-500' : 'bg-red-900/40 text-red-400'}`}>
                    {status === 'ok' ? 'Çalışıyor' : status === 'disabled' ? 'Kapalı' : 'Hata'}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-gray-600">Modül durumu henüz alınmadı.</p>
          )}
          {hd?.policy && (
            <p className="text-xs text-gray-500 mt-3">Politika sürümü: v{hd.policy.version} · {hd.policy.rules_count} kural</p>
          )}
        </div>
      </div>

      {}
      {detail.events_by_type?.length > 0 && (
        <div className="card">
          <h2 className="text-sm font-semibold text-gray-300 mb-3">Olay Türü Dağılımı</h2>
          <div className="flex flex-wrap gap-2">
            {detail.events_by_type.map(t => (
              <span key={t.type} className="text-xs bg-gray-900/60 border border-gray-800 rounded px-2.5 py-1 text-gray-300">
                {t.type} <span className="text-gray-500 ml-1">{t.count}</span>
              </span>
            ))}
          </div>
        </div>
      )}

      {}
      <div className="card p-0 overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-gray-800">
          <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
            <FolderLock className="w-4 h-4 text-amber-400" /> Karantina
            <span className="text-xs text-gray-600">({quarantine.length})</span>
          </h2>
          {!isOnline && <span className="text-[10px] text-gray-600">Ajan çevrimdışı — işlemler ertelenir</span>}
        </div>
        <table className="w-full text-sm">
          <thead>
            <tr className="text-xs text-gray-500 border-b border-gray-800">
              <th className="text-left px-4 py-2 font-medium">Zaman</th>
              <th className="text-left px-4 py-2 font-medium">Dosya</th>
              <th className="text-left px-4 py-2 font-medium">Tür</th>
              <th className="text-right px-4 py-2 font-medium">İşlem</th>
            </tr>
          </thead>
          <tbody>
            {quarantine.length === 0 && <tr><td colSpan={4} className="text-center py-6 text-gray-600">Karantinada dosya yok</td></tr>}
            {quarantine.map(q => (
              <tr key={q.quarantine_id} className="table-row">
                <td className="px-4 py-2 text-xs text-gray-500 whitespace-nowrap">
                  {formatDistanceToNow(new Date(q.quarantined_at), { addSuffix: true, locale: tr })}
                </td>
                <td className="px-4 py-2 text-xs text-gray-300 font-mono max-w-xs truncate" title={q.original_path}>{q.original_path}</td>
                <td className="px-4 py-2 text-xs text-orange-400">{q.match_types || '—'}</td>
                <td className="px-4 py-2 text-right whitespace-nowrap">
                  <button
                    onClick={() => { if (window.confirm(`Dosya orijinal yerine geri alınsın mı?\n${q.original_path}`)) qRestore.mutate(q.quarantine_id) }}
                    disabled={!isOnline}
                    className="btn-ghost inline-flex items-center gap-1 text-xs py-1 disabled:opacity-40"
                    title="Geri al">
                    <RotateCcw className="w-3.5 h-3.5 text-green-400" /> Geri Al
                  </button>
                  <button
                    onClick={() => { if (window.confirm(`Dosya KALICI olarak silinsin mi? Bu işlem geri alınamaz.\n${q.original_path}`)) qDelete.mutate(q.quarantine_id) }}
                    disabled={!isOnline}
                    className="btn-ghost inline-flex items-center gap-1 text-xs py-1 ml-1 disabled:opacity-40"
                    title="Kalıcı sil">
                    <Trash2 className="w-3.5 h-3.5 text-red-400" /> Sil
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {}
      <div className="card p-0 overflow-hidden">
        <h2 className="text-sm font-semibold text-gray-300 px-4 py-3 border-b border-gray-800">Son Olaylar</h2>
        <table className="w-full text-sm">
          <thead>
            <tr className="text-xs text-gray-500 border-b border-gray-800">
              <th className="text-left px-4 py-2 font-medium">Zaman</th>
              <th className="text-left px-4 py-2 font-medium">Tür</th>
              <th className="text-left px-4 py-2 font-medium">Önem</th>
              <th className="text-left px-4 py-2 font-medium">Detay</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 && <tr><td colSpan={4} className="text-center py-6 text-gray-600">Olay bulunamadı</td></tr>}
            {events.map(e => (
              <tr key={e.id} className="table-row">
                <td className="px-4 py-2 text-xs text-gray-500 whitespace-nowrap">
                  {formatDistanceToNow(new Date(e.timestamp), { addSuffix: true, locale: tr })}
                </td>
                <td className="px-4 py-2 text-xs text-gray-300">{e.type}</td>
                <td className="px-4 py-2">
                  <span className={`text-[10px] uppercase px-1.5 py-0.5 rounded ${
                    e.severity === 'critical' ? 'bg-red-900/40 text-red-400' :
                    e.severity === 'warning' ? 'bg-amber-900/40 text-amber-400' : 'bg-gray-800 text-gray-400'}`}>
                    {e.severity}
                  </span>
                </td>
                <td className="px-4 py-2 text-xs text-gray-500 max-w-md truncate">
                  {e.details?.path || e.details?.rule_description || e.details?.matched_value || JSON.stringify(e.details).slice(0, 80)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function InfoCard({ icon, label, value, mono }: { icon: React.ReactNode; label: string; value: string; mono?: boolean }) {
  return (
    <div className="card">
      <div className="flex items-center gap-2 mb-1">{icon}<span className="text-xs text-gray-500">{label}</span></div>
      <p className={`text-sm text-gray-200 ${mono ? 'font-mono' : ''} truncate`}>{value}</p>
    </div>
  )
}

function StatCard({ label, value, color, icon }: { label: string; value: number | string; color: string; icon: React.ReactNode }) {
  return (
    <div className="card flex items-center justify-between">
      <div>
        <p className={`text-2xl font-bold ${color}`}>{value}</p>
        <p className="text-xs text-gray-500 mt-0.5">{label}</p>
      </div>
      <div className={color}>{icon}</div>
    </div>
  )
}

function Gauge({ icon, label, pct, detail }: { icon: React.ReactNode; label: string; pct: number; detail?: string }) {
  const color = pct > 90 ? 'bg-red-500' : pct > 70 ? 'bg-amber-500' : 'bg-green-500'
  return (
    <div>
      <div className="flex items-center justify-between text-xs mb-1">
        <span className="flex items-center gap-1.5 text-gray-400">{icon}{label}</span>
        <span className="text-gray-400">{pct}% {detail && <span className="text-gray-600">· {detail}</span>}</span>
      </div>
      <div className="h-1.5 bg-gray-800 rounded-full overflow-hidden">
        <div className={`h-full ${color} transition-all`} style={{ width: `${Math.min(pct, 100)}%` }} />
      </div>
    </div>
  )
}
