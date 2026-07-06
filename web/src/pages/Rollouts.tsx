import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Rocket, ChevronRight, X, CheckCircle2, XCircle, Clock, PlayCircle } from 'lucide-react'
import { rolloutAPI, groupsAPI, type Rollout, type AgentGroup } from '../api/client'
import { formatDistanceToNow } from 'date-fns'
import { tr } from 'date-fns/locale'

const STATUS_META: Record<Rollout['status'], { label: string; cls: string; icon: typeof Clock }> = {
  canary:    { label: 'Canary',      cls: 'text-blue-400',   icon: PlayCircle },
  soaking:   { label: 'Bekliyor',    cls: 'text-amber-400',  icon: Clock },
  promoting: { label: 'Terfi',       cls: 'text-blue-400',   icon: ChevronRight },
  completed: { label: 'Tamamlandı',  cls: 'text-green-400',  icon: CheckCircle2 },
  failed:    { label: 'Durduruldu',  cls: 'text-red-400',    icon: XCircle },
  aborted:   { label: 'İptal',       cls: 'text-gray-400',   icon: XCircle },
}

function CreateDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient()
  const [form, setForm] = useState({
    target_version: '', download_url: '', expected_sha256: '', signature: '',
    group_id: '' as string, canary_percent: 10, soak_minutes: 30,
  })
  const [err, setErr] = useState('')
  const { data: groups = [] } = useQuery<AgentGroup[]>({
    queryKey: ['groups'], queryFn: () => groupsAPI.list().then(r => r.data),
  })

  const create = useMutation({
    mutationFn: () => rolloutAPI.create({
      target_version: form.target_version,
      download_url: form.download_url,
      expected_sha256: form.expected_sha256,
      signature: form.signature,
      group_id: form.group_id ? Number(form.group_id) : null,
      canary_percent: form.canary_percent,
      soak_minutes: form.soak_minutes,
    }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['rollouts'] }); onClose() },
    onError: (e: unknown) => setErr((e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Başlatılamadı'),
  })

  const set = (k: string, v: string | number) => setForm(f => ({ ...f, [k]: v }))

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/60" />
      <div className="relative w-full max-w-lg max-h-[88vh] overflow-y-auto login-card p-6"
           style={{ background: 'var(--s1)' }} onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Rocket className="w-4 h-4 text-blue-400" /> Aşamalı Güncelleme Başlat
          </h2>
          <button onClick={onClose} className="btn-icon"><X className="w-4 h-4" /></button>
        </div>

        <p className="text-xs text-gray-500 mb-4">
          Güncelleme önce küçük bir canary grubuna gider, bekleme süresince izlenir; sağlıklıysa
          otomatik olarak kalan ajanlara terfi eder. <b>signature</b> alanı için <code>make agent-sign</code> çıktısını kullanın.
        </p>

        {err && <div className="mb-3 p-2.5 rounded-lg bg-red-500/10 border border-red-500/25 text-red-400 text-xs">{err}</div>}

        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Hedef Sürüm"><input className="input text-sm" value={form.target_version} onChange={e => set('target_version', e.target.value)} placeholder="örn. 1.1.0" /></Field>
            <Field label="Grup (boş = tüm ajanlar)">
              <select className="select text-sm" value={form.group_id} onChange={e => set('group_id', e.target.value)}>
                <option value="">Tüm Ajanlar</option>
                {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
              </select>
            </Field>
          </div>
          <Field label="İndirme URL'si"><input className="input text-sm" value={form.download_url} onChange={e => set('download_url', e.target.value)} placeholder="https://…/dlp-agent" /></Field>
          <Field label="Beklenen SHA-256"><input className="input text-sm font-mono" value={form.expected_sha256} onChange={e => set('expected_sha256', e.target.value)} /></Field>
          <Field label="İmza (Ed25519)"><input className="input text-sm font-mono" value={form.signature} onChange={e => set('signature', e.target.value)} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label={`Canary %${form.canary_percent}`}>
              <input type="range" min={5} max={50} value={form.canary_percent} onChange={e => set('canary_percent', Number(e.target.value))} className="w-full accent-blue-500" />
            </Field>
            <Field label="Bekleme (dk)"><input type="number" className="input text-sm" value={form.soak_minutes} onChange={e => set('soak_minutes', Number(e.target.value))} /></Field>
          </div>
        </div>

        <div className="flex gap-2 mt-5">
          <button onClick={onClose} className="btn-ghost flex-1 justify-center">İptal</button>
          <button onClick={() => { setErr(''); create.mutate() }}
            disabled={create.isPending || !form.target_version || !form.signature}
            className="btn-primary flex-1 justify-center">
            {create.isPending ? 'Başlatılıyor…' : 'Canary Başlat'}
          </button>
        </div>
      </div>
    </div>
  )
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <label className="block text-[11px] text-gray-400 mb-1.5 uppercase tracking-wider">{label}</label>
      {children}
    </div>
  )
}

export default function Rollouts() {
  const qc = useQueryClient()
  const [showCreate, setShowCreate] = useState(false)
  const { data = [], isLoading } = useQuery<Rollout[]>({
    queryKey: ['rollouts'],
    queryFn: () => rolloutAPI.list().then(r => r.data),
    refetchInterval: 15_000,
  })
  const promote = useMutation({
    mutationFn: (id: number) => rolloutAPI.promote(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rollouts'] }),
  })
  const abort = useMutation({
    mutationFn: (id: number) => rolloutAPI.abort(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rollouts'] }),
  })

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white">Aşamalı Güncellemeler</h1>
          <p className="text-gray-500 text-sm mt-0.5">Canary rollout — bozuk sürümün tüm filoyu düşürmesini önleyin</p>
        </div>
        <button onClick={() => setShowCreate(true)} className="btn-primary">
          <Rocket className="w-4 h-4" /> Yeni Rollout
        </button>
      </div>

      <div className="space-y-3">
        {isLoading && <div className="card text-gray-500 text-sm">Yükleniyor…</div>}
        {!isLoading && data.length === 0 && (
          <div className="card py-12 text-center">
            <Rocket className="w-9 h-9 text-gray-700 mx-auto mb-2" />
            <p className="text-gray-500 text-sm">Henüz aşamalı güncelleme yok.</p>
          </div>
        )}
        {data.map(r => {
          const m = STATUS_META[r.status]
          const Icon = m.icon
          const pct = r.total_agents > 0 ? Math.round(((r.canary_count + r.promoted_count) / r.total_agents) * 100) : 0
          return (
            <div key={r.id} className="card">
              <div className="flex items-start justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-white">v{r.target_version}</span>
                    <span className={`inline-flex items-center gap-1 text-xs font-medium ${m.cls}`}>
                      <Icon className="w-3.5 h-3.5" /> {m.label}
                    </span>
                  </div>
                  <p className="text-xs text-gray-500 mt-0.5">
                    {formatDistanceToNow(new Date(r.created_at), { addSuffix: true, locale: tr })} ·
                    canary %{r.canary_percent} ({r.canary_count} ajan) · {r.total_agents} hedef
                  </p>
                  {r.status_reason && <p className="text-xs text-gray-400 mt-1">{r.status_reason}</p>}
                </div>
                {(r.status === 'soaking' || r.status === 'failed') && (
                  <div className="flex gap-2">
                    <button onClick={() => promote.mutate(r.id)} disabled={promote.isPending}
                      className="btn-ghost text-xs border" style={{ borderColor: 'var(--line)' }}>
                      Kalanlara Terfi
                    </button>
                    <button onClick={() => abort.mutate(r.id)} disabled={abort.isPending}
                      className="btn-ghost text-xs hover:!text-red-400">İptal</button>
                  </div>
                )}
              </div>
              <div className="mt-3 h-2 rounded-full overflow-hidden" style={{ background: 'var(--s1)' }}>
                <div className="h-full rounded-full transition-all"
                     style={{ width: `${pct}%`, background: r.status === 'failed' ? '#ef4444' : r.status === 'completed' ? '#22c55e' : '#3b82f6' }} />
              </div>
              <p className="text-[11px] text-gray-600 mt-1 tabular">
                {r.canary_count + r.promoted_count}/{r.total_agents} ajana dağıtıldı (%{pct})
              </p>
            </div>
          )
        })}
      </div>

      {showCreate && <CreateDialog onClose={() => setShowCreate(false)} />}
    </div>
  )
}
