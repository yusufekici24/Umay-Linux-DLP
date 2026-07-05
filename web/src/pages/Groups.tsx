import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Boxes, Plus, Trash2, Pencil, RotateCw, Upload, X, Monitor,
  Circle, BookOpen, ChevronRight, Users, Check,
} from 'lucide-react'
import { groupsAPI, agentsAPI, policiesAPI, type AgentGroup, type Agent, type Policy } from '../api/client'

interface ToastMsg { type: 'success' | 'error' | 'info'; text: string }

export default function Groups() {
  const qc = useQueryClient()
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [toast, setToast] = useState<ToastMsg | null>(null)
  const [form, setForm] = useState<{ id?: number; name: string; description: string } | null>(null)
  const [upgradeFor, setUpgradeFor] = useState<AgentGroup | null>(null)
  const [upgradeForm, setUpgradeForm] = useState({ url: '', sha: '', version: '' })

  const flash = (msg: ToastMsg) => { setToast(msg); setTimeout(() => setToast(null), 4000) }

  const { data: groups = [], isLoading } = useQuery<AgentGroup[]>({
    queryKey: ['groups'],
    queryFn: () => groupsAPI.list().then(r => r.data),
  })

  const { data: agents = [] } = useQuery<Agent[]>({
    queryKey: ['agents'],
    queryFn: () => agentsAPI.list().then(r => r.data),
    refetchInterval: 30_000,
  })

  const { data: policies = [] } = useQuery<Policy[]>({
    queryKey: ['policies'],
    queryFn: () => policiesAPI.list().then(r => r.data),
  })

  const save = useMutation({
    mutationFn: (f: { id?: number; name: string; description: string }) =>
      f.id ? groupsAPI.update(f.id, { name: f.name, description: f.description })
           : groupsAPI.create({ name: f.name, description: f.description }),
    onSuccess: () => { setForm(null); qc.invalidateQueries({ queryKey: ['groups'] }); flash({ type: 'success', text: 'Grup kaydedildi' }) },
    onError: () => flash({ type: 'error', text: 'Grup kaydedilemedi (ad benzersiz olmalı)' }),
  })

  const remove = useMutation({
    mutationFn: (id: number) => groupsAPI.delete(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['groups'] }); qc.invalidateQueries({ queryKey: ['agents'] })
      setSelectedId(null); flash({ type: 'success', text: 'Grup silindi' })
    },
  })

  const restart = useMutation({
    mutationFn: (id: number) => groupsAPI.restart(id),
    onSuccess: (r) => flash({ type: 'success', text: r.data.message || `${r.data.delivered_count}/${r.data.total_count} ajana restart iletildi` }),
    onError: () => flash({ type: 'error', text: 'Grup restart başarısız' }),
  })

  const upgrade = useMutation({
    mutationFn: ({ id, body }: { id: number; body: { download_url: string; expected_sha256: string; target_version?: string } }) =>
      groupsAPI.update_agents(id, body),
    onSuccess: (r) => { flash({ type: 'success', text: r.data.message || `${r.data.delivered_count}/${r.data.total_count} ajana yükseltme iletildi` }); setUpgradeFor(null) },
    onError: () => flash({ type: 'error', text: 'Grup yükseltme başarısız' }),
  })

  function submitUpgrade() {
    if (!upgradeFor) return
    if (!upgradeForm.url || !upgradeForm.sha) { flash({ type: 'error', text: 'Download URL ve SHA-256 zorunlu' }); return }
    upgrade.mutate({ id: upgradeFor.id, body: { download_url: upgradeForm.url, expected_sha256: upgradeForm.sha, target_version: upgradeForm.version } })
  }

  const selected = groups.find(g => g.id === selectedId) ?? null
  const groupAgents = selected ? agents.filter(a => a.group_id === selected.id) : []
  const groupPolicies = selected ? policies.filter(p => p.group_id === selected.id) : []

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-display font-bold text-white tracking-tight">İstemci Grupları</h1>
          <p className="text-gray-500 text-sm mt-1">Ajanları gruplayın · gruba politika basın · toplu yeniden başlat/yükselt</p>
        </div>
        <button onClick={() => { setForm({ name: '', description: '' }) }} className="btn-primary">
          <Plus className="w-4 h-4" /> Yeni Grup
        </button>
      </div>

      {toast && (
        <div className={`card border-l-2 animate-slide-up ${
          toast.type === 'success' ? '!border-l-green-500' : toast.type === 'error' ? '!border-l-red-500' : '!border-l-blue-500'
        }`}>
          <p className="text-sm text-gray-200">{toast.text}</p>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {}
        <div className="space-y-2 lg:col-span-1">
          {isLoading && <p className="text-gray-500 text-sm">Yükleniyor...</p>}
          {!isLoading && groups.length === 0 && (
            <div className="card text-center py-10">
              <Boxes className="w-8 h-8 text-gray-700 mx-auto mb-2" />
              <p className="text-gray-600 text-sm">Henüz grup yok</p>
              <button onClick={() => setForm({ name: '', description: '' })} className="btn-ghost text-xs mt-3">İlk grubu oluştur</button>
            </div>
          )}
          {groups.map(g => {
            const count = g.agent_count ?? agents.filter(a => a.group_id === g.id).length
            const activeCount = agents.filter(a => a.group_id === g.id && a.status === 'active').length
            const isSel = selectedId === g.id
            return (
              <button key={g.id} onClick={() => setSelectedId(g.id)}
                className={`card w-full text-left transition-all ${isSel ? '!border-blue-500/40 shadow-glow' : 'hover:!border-gray-600'}`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0"
                         style={{ background: 'rgba(99,102,241,0.14)', border: '1px solid rgba(99,102,241,0.3)' }}>
                      <Boxes className="w-4 h-4 text-indigo-300" />
                    </div>
                    <div className="min-w-0">
                      <p className="font-medium text-gray-100 truncate">{g.name}</p>
                      <p className="text-xs text-gray-500 truncate">{g.description || 'Açıklama yok'}</p>
                    </div>
                  </div>
                  <ChevronRight className={`w-4 h-4 shrink-0 transition-colors ${isSel ? 'text-blue-400' : 'text-gray-600'}`} />
                </div>
                <div className="flex items-center gap-4 mt-3 text-xs">
                  <span className="flex items-center gap-1.5 text-gray-400"><Users className="w-3.5 h-3.5" /> <span className="tabular">{count}</span> ajan</span>
                  <span className="flex items-center gap-1.5 text-green-400"><Circle className="w-2 h-2 fill-current" /> <span className="tabular">{activeCount}</span> aktif</span>
                </div>
              </button>
            )
          })}
        </div>

        {}
        <div className="lg:col-span-2">
          {!selected ? (
            <div className="card h-full flex items-center justify-center py-20 text-center">
              <div>
                <Boxes className="w-10 h-10 text-gray-700 mx-auto mb-3" />
                <p className="text-gray-500 text-sm">Detayları görmek için bir grup seçin</p>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              {}
              <div className="card">
                <div className="flex items-start justify-between flex-wrap gap-3">
                  <div>
                    <h2 className="text-lg font-display font-semibold text-white">{selected.name}</h2>
                    <p className="text-sm text-gray-500 mt-0.5">{selected.description || 'Açıklama yok'}</p>
                  </div>
                  <div className="flex gap-2">
                    <button onClick={() => { setForm({ id: selected.id, name: selected.name, description: selected.description }) }}
                      className="btn-icon" title="Düzenle"><Pencil className="w-4 h-4" /></button>
                    <button onClick={() => { if (window.confirm(`"${selected.name}" grubu silinsin mi? Ajanların atamaları kaldırılır.`)) remove.mutate(selected.id) }}
                      className="btn-icon hover:!text-red-400" title="Sil"><Trash2 className="w-4 h-4" /></button>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2 mt-4 pt-4" style={{ borderTop: '1px solid var(--line)' }}>
                  <button
                    onClick={() => { if (window.confirm(`"${selected.name}" grubundaki tüm bağlı ajanlara restart gönderilsin mi?`)) restart.mutate(selected.id) }}
                    disabled={restart.isPending || groupAgents.length === 0}
                    className="btn-primary text-xs py-2 disabled:opacity-50">
                    <RotateCw className="w-3.5 h-3.5" /> Grubu Yeniden Başlat
                  </button>
                  <button
                    onClick={() => { setUpgradeFor(selected); setUpgradeForm({ url: '', sha: '', version: '' }) }}
                    disabled={groupAgents.length === 0}
                    className="btn-ghost text-xs py-2 disabled:opacity-50">
                    <Upload className="w-3.5 h-3.5 text-purple-400" /> Grubu Yükselt
                  </button>
                  <Link to="/agents" className="btn-ghost text-xs py-2">
                    <Users className="w-3.5 h-3.5" /> Ajan Ata (Ajanlar sayfası)
                  </Link>
                </div>
              </div>

              {}
              <div className="card">
                <h3 className="text-sm font-semibold text-gray-300 flex items-center gap-2 mb-3">
                  <BookOpen className="w-4 h-4 text-blue-400" /> Gruba Atanmış Politikalar
                  <span className="chip ml-auto">{groupPolicies.length}</span>
                </h3>
                {groupPolicies.length === 0 ? (
                  <p className="text-xs text-gray-600">
                    Bu gruba özel politika yok. <Link to="/policies" className="text-blue-400 hover:underline">Politikalar</Link> sayfasından
                    kapsamı "Grup → {selected.name}" seçerek politika atayabilirsiniz.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {groupPolicies.map(p => (
                      <div key={p.id} className="flex items-center justify-between rounded-lg px-3 py-2" style={{ background: 'var(--s1)' }}>
                        <div className="flex items-center gap-2">
                          {p.enabled ? <Check className="w-3.5 h-3.5 text-green-400" /> : <X className="w-3.5 h-3.5 text-gray-600" />}
                          <span className="text-sm text-gray-200">{p.name}</span>
                        </div>
                        <span className="text-xs text-gray-500">{p.rules?.length ?? 0} kural · v{p.version}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {}
              <div className="card p-0 overflow-hidden">
                <h3 className="text-sm font-semibold text-gray-300 flex items-center gap-2 px-4 py-3" style={{ borderBottom: '1px solid var(--line)' }}>
                  <Monitor className="w-4 h-4 text-blue-400" /> Gruptaki Ajanlar
                  <span className="chip ml-auto">{groupAgents.length}</span>
                </h3>
                {groupAgents.length === 0 ? (
                  <p className="text-xs text-gray-600 px-4 py-6 text-center">Bu grupta ajan yok. Ajanlar sayfasından toplu atama yapabilirsiniz.</p>
                ) : (
                  <table className="w-full text-sm">
                    <tbody>
                      {groupAgents.map(a => (
                        <tr key={a.id} className="table-row">
                          <td className="px-4 py-2.5 w-8">
                            <Circle className={`w-2.5 h-2.5 fill-current ${a.status === 'blocked' ? 'text-red-500' : a.status === 'active' ? 'text-green-500' : 'text-gray-600'}`} />
                          </td>
                          <td className="px-2 py-2.5">
                            <Link to={`/agents/${a.id}`} className="font-medium text-gray-200 hover:text-blue-400">{a.hostname}</Link>
                          </td>
                          <td className="px-4 py-2.5 text-xs text-gray-400 font-mono">{a.ip_address || '—'}</td>
                          <td className="px-4 py-2.5 text-xs"><span className="chip font-mono">v{a.agent_version || '—'}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {}
      {form && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="card max-w-md w-full space-y-4 animate-slide-up">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-display font-semibold text-white">{form.id ? 'Grubu Düzenle' : 'Yeni Grup'}</h2>
              <button onClick={() => setForm(null)} className="btn-icon"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-gray-400 mb-1">Grup Adı</label>
                <input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })}
                  placeholder="Muhasebe, Ar-Ge, Yönetim…" className="input" autoFocus />
              </div>
              <div>
                <label className="block text-xs text-gray-400 mb-1">Açıklama (opsiyonel)</label>
                <input value={form.description} onChange={e => setForm({ ...form, description: e.target.value })}
                  placeholder="Finans departmanı istemcileri" className="input" />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button onClick={() => setForm(null)} className="btn-ghost">İptal</button>
              <button onClick={() => form.name.trim() && save.mutate(form)} disabled={save.isPending || !form.name.trim()} className="btn-primary disabled:opacity-50">
                {save.isPending ? 'Kaydediliyor...' : 'Kaydet'}
              </button>
            </div>
          </div>
        </div>
      )}

      {}
      {upgradeFor && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="card max-w-md w-full space-y-4 animate-slide-up">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-display font-semibold text-white">Grubu Yükselt</h2>
                <p className="text-xs text-gray-500 mt-1">{upgradeFor.name} — gruptaki tüm bağlı ajanlara uygulanır</p>
              </div>
              <button onClick={() => setUpgradeFor(null)} className="btn-icon"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 text-sm">
              <div>
                <label className="block text-xs text-gray-400 mb-1">Yeni binary URL (HTTPS)</label>
                <input type="url" value={upgradeForm.url} onChange={e => setUpgradeForm(f => ({ ...f, url: e.target.value }))}
                  placeholder="https://artifacts.example.com/dlp-agent-1.0.1" className="input text-xs" />
              </div>
              <div>
                <label className="block text-xs text-gray-400 mb-1">Beklenen SHA-256</label>
                <input type="text" value={upgradeForm.sha} onChange={e => setUpgradeForm(f => ({ ...f, sha: e.target.value.toLowerCase() }))}
                  placeholder="abc123..." className="input text-xs font-mono" />
                <p className="text-[10px] text-gray-600 mt-1">Her ajan indirdiği binary'yi bu hash ile doğrular.</p>
              </div>
              <div>
                <label className="block text-xs text-gray-400 mb-1">Hedef sürüm (opsiyonel)</label>
                <input type="text" value={upgradeForm.version} onChange={e => setUpgradeForm(f => ({ ...f, version: e.target.value }))}
                  placeholder="1.0.1" className="input text-xs" />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button onClick={() => setUpgradeFor(null)} className="btn-ghost">İptal</button>
              <button onClick={submitUpgrade} disabled={upgrade.isPending} className="btn-primary disabled:opacity-50">
                <Upload className="w-4 h-4" /> {upgrade.isPending ? 'Gönderiliyor...' : 'Yükseltmeyi Başlat'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
