import { useState, useMemo } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Monitor, Circle, RefreshCw, Trash2, RotateCw, Power,
  Upload, Activity, MoreVertical, Wifi, WifiOff, ChevronRight,
  Boxes, X, CheckSquare, Square,
} from 'lucide-react'
import { agentsAPI, groupsAPI, type Agent, type AgentGroup } from '../api/client'
import { formatDistanceToNow } from 'date-fns'
import { tr } from 'date-fns/locale'

interface ToastMsg {
  type: 'success' | 'error' | 'info'
  text: string
}

export default function Agents() {
  const qc = useQueryClient()
  const [openMenu, setOpenMenu] = useState<string | null>(null)
  const [toast, setToast] = useState<ToastMsg | null>(null)
  const [updateModal, setUpdateModal] = useState<Agent | null>(null)
  const [updateForm, setUpdateForm] = useState({ url: '', sha: '', version: '' })
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [groupFilter, setGroupFilter] = useState<string>('')
  const [assignModal, setAssignModal] = useState(false)
  const [assignTarget, setAssignTarget] = useState<string>('') 

  const { data = [], isLoading, refetch } = useQuery<Agent[]>({
    queryKey: ['agents'],
    queryFn: () => agentsAPI.list().then(r => r.data),
    refetchInterval: 30_000,
  })

  const { data: groups = [] } = useQuery<AgentGroup[]>({
    queryKey: ['groups'],
    queryFn: () => groupsAPI.list().then(r => r.data),
  })

  function flash(msg: ToastMsg) {
    setToast(msg)
    setTimeout(() => setToast(null), 4000)
  }

  const remove = useMutation({
    mutationFn: (id: string) => agentsAPI.delete(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['agents'] }),
  })

  const approve = useMutation({
    mutationFn: (id: string) => agentsAPI.approve(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['agents'] })
      flash({ type: 'success', text: 'Ajan kaydı onaylandı' })
    },
    onError: () => flash({ type: 'error', text: 'Onay başarısız' }),
  })

  const restart = useMutation({
    mutationFn: (id: string) => agentsAPI.restart(id),
    onSuccess: (r) => flash({
      type: r.data.delivered ? 'success' : 'info',
      text: r.data.delivered ? 'Restart komutu iletildi' : (r.data.message || 'Agent şu anda bağlı değil'),
    }),
    onError: () => flash({ type: 'error', text: 'Restart komutu gönderilemedi' }),
  })

  const reload = useMutation({
    mutationFn: (id: string) => agentsAPI.reload(id),
    onSuccess: (r) => flash({
      type: r.data.delivered ? 'success' : 'info',
      text: r.data.delivered ? 'Reload komutu iletildi' : (r.data.message || 'Agent şu anda bağlı değil'),
    }),
    onError: () => flash({ type: 'error', text: 'Reload komutu gönderilemedi' }),
  })

  const shutdown = useMutation({
    mutationFn: (id: string) => agentsAPI.shutdown(id),
    onSuccess: (r) => flash({
      type: r.data.delivered ? 'success' : 'info',
      text: r.data.delivered ? 'Shutdown komutu iletildi' : (r.data.message || 'Agent şu anda bağlı değil'),
    }),
    onError: () => flash({ type: 'error', text: 'Shutdown komutu gönderilemedi' }),
  })

  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: { download_url: string; expected_sha256: string; target_version?: string } }) =>
      agentsAPI.update(id, body),
    onSuccess: (r) => {
      flash({
        type: r.data.delivered ? 'success' : 'info',
        text: r.data.delivered ? 'Update komutu iletildi' : (r.data.message || 'Agent şu anda bağlı değil'),
      })
      setUpdateModal(null)
    },
    onError: () => flash({ type: 'error', text: 'Update komutu gönderilemedi' }),
  })

  const restartAll = useMutation({
    mutationFn: () => agentsAPI.restartAll(),
    onSuccess: (r) => flash({
      type: 'success',
      text: `${r.data.delivered_count}/${r.data.connected_count} bağlı ajana restart komutu gönderildi`,
    }),
    onError: () => flash({ type: 'error', text: 'Toplu restart başarısız' }),
  })

  
  const bulkAssign = useMutation({
    mutationFn: (groupId: number) => groupsAPI.bulkAssign(groupId, [...selected]),
    onSuccess: (r) => {
      flash({ type: 'success', text: `${r.data.affected} ajanın grubu güncellendi` })
      setAssignModal(false); setAssignTarget(''); setSelected(new Set())
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['groups'] })
    },
    onError: () => flash({ type: 'error', text: 'Toplu grup atama başarısız' }),
  })

  const bulkRestart = useMutation({
    mutationFn: async () => {
      const ids = [...selected]
      const results = await Promise.allSettled(ids.map(id => agentsAPI.restart(id)))
      return results.filter(r => r.status === 'fulfilled' && r.value.data.delivered).length
    },
    onSuccess: (count) => {
      flash({ type: 'success', text: `${count}/${selected.size} ajana restart komutu iletildi` })
      setSelected(new Set())
    },
    onError: () => flash({ type: 'error', text: 'Toplu restart başarısız' }),
  })

  const bulkDelete = useMutation({
    mutationFn: async () => {
      await Promise.allSettled([...selected].map(id => agentsAPI.delete(id)))
    },
    onSuccess: () => {
      flash({ type: 'success', text: `${selected.size} ajan kaydı silindi` })
      setSelected(new Set())
      qc.invalidateQueries({ queryKey: ['agents'] })
    },
  })

  function confirmDelete(agent: Agent) {
    if (window.confirm(`"${agent.hostname}" cihazı kayıtlardan silinsin mi?\nCihaz yeniden başladığında otomatik olarak tekrar kaydolacaktır.`)) {
      remove.mutate(agent.id)
    }
  }

  function confirmShutdown(agent: Agent) {
    if (window.confirm(`"${agent.hostname}" üzerindeki agent durdurulsun mu?`)) {
      shutdown.mutate(agent.id)
    }
  }

  function openUpdate(agent: Agent) {
    setUpdateModal(agent)
    setUpdateForm({ url: '', sha: '', version: '' })
    setOpenMenu(null)
  }

  function submitUpdate() {
    if (!updateModal) return
    if (!updateForm.url || !updateForm.sha) {
      flash({ type: 'error', text: 'Download URL ve SHA-256 zorunlu' })
      return
    }
    update.mutate({
      id: updateModal.id,
      body: { download_url: updateForm.url, expected_sha256: updateForm.sha, target_version: updateForm.version },
    })
  }

  function submitBulkAssign() {
    if (assignTarget === '') { flash({ type: 'error', text: 'Bir hedef seçin' }); return }
    bulkAssign.mutate(Number(assignTarget)) 
  }

  const active = data.filter(a => a.status === 'active')
  const blocked = data.filter(a => a.status === 'blocked')

  
  const filtered = useMemo(() => {
    if (!groupFilter) return data
    if (groupFilter === 'none') return data.filter(a => !a.group_id)
    return data.filter(a => String(a.group_id) === groupFilter)
  }, [data, groupFilter])

  const allVisibleSelected = filtered.length > 0 && filtered.every(a => selected.has(a.id))

  function toggleOne(id: string) {
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id); else next.add(id)
      return next
    })
  }
  function toggleAll() {
    setSelected(prev => {
      if (filtered.every(a => prev.has(a.id))) {
        const next = new Set(prev)
        filtered.forEach(a => next.delete(a.id))
        return next
      }
      return new Set([...prev, ...filtered.map(a => a.id)])
    })
  }

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      {}
      <div className="flex items-end justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-display font-bold text-white tracking-tight">Ajanlar</h1>
          <p className="text-gray-500 text-sm mt-1">
            <span className="text-green-400 font-medium tabular">{active.length}</span> aktif ·
            <span className="tabular"> {data.length}</span> kayıtlı istemci
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => { if (window.confirm('Bağlı tüm ajanlara restart komutu gönderilecek. Devam edilsin mi?')) restartAll.mutate() }}
            disabled={restartAll.isPending || active.length === 0}
            className="btn-ghost disabled:opacity-50"
          >
            <RotateCw className="w-4 h-4" /> Tümünü Yeniden Başlat
          </button>
          <button onClick={() => refetch()} className="btn-icon"><RefreshCw className="w-4 h-4" /></button>
        </div>
      </div>

      {}
      {toast && (
        <div className={`card border-l-2 animate-slide-up ${
          toast.type === 'success' ? '!border-l-green-500' :
          toast.type === 'error'   ? '!border-l-red-500'   : '!border-l-blue-500'
        }`}>
          <p className="text-sm text-gray-200">{toast.text}</p>
        </div>
      )}

      {}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          { label: 'Toplam', value: data.length, color: 'text-gray-200', dot: 'bg-gray-500' },
          { label: 'Aktif', value: active.length, color: 'text-green-400', dot: 'bg-green-500' },
          { label: 'Pasif', value: data.length - active.length - blocked.length, color: 'text-gray-400', dot: 'bg-gray-600' },
          { label: 'Engelli', value: blocked.length, color: 'text-red-400', dot: 'bg-red-500' },
        ].map(s => (
          <div key={s.label} className="card flex items-center gap-3">
            <span className={`w-2 h-2 rounded-full ${s.dot}`} />
            <div>
              <p className={`text-2xl font-display font-bold tabular ${s.color}`}>{s.value}</p>
              <p className="text-xs text-gray-500">{s.label}</p>
            </div>
          </div>
        ))}
      </div>

      {}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div className="flex items-center gap-2">
          <Boxes className="w-4 h-4 text-gray-500" />
          <select value={groupFilter} onChange={e => setGroupFilter(e.target.value)} className="select py-1.5 text-xs w-52">
            <option value="">Tüm gruplar</option>
            <option value="none">Gruba atanmamış</option>
            {groups.map(g => <option key={g.id} value={g.id}>{g.name} ({g.agent_count ?? 0})</option>)}
          </select>
        </div>
      </div>

      {}
      {selected.size > 0 && (
        <div className="card flex items-center justify-between flex-wrap gap-3 !border-blue-500/30 animate-slide-up"
             style={{ background: 'linear-gradient(180deg, rgba(37,99,235,0.08), var(--s2))' }}>
          <div className="flex items-center gap-2 text-sm">
            <CheckSquare className="w-4 h-4 text-blue-400" />
            <span className="font-medium text-white tabular">{selected.size}</span>
            <span className="text-gray-400">ajan seçildi</span>
            <button onClick={() => setSelected(new Set())} className="text-gray-500 hover:text-gray-300 ml-2 text-xs">temizle</button>
          </div>
          <div className="flex gap-2">
            <button onClick={() => { setAssignModal(true); setAssignTarget('') }} className="btn-primary text-xs py-1.5">
              <Boxes className="w-3.5 h-3.5" /> Gruba Ata
            </button>
            <button onClick={() => { if (window.confirm(`${selected.size} ajana restart gönderilsin mi?`)) bulkRestart.mutate() }}
                    disabled={bulkRestart.isPending} className="btn-ghost text-xs py-1.5 disabled:opacity-50">
              <RotateCw className="w-3.5 h-3.5 text-blue-400" /> Yeniden Başlat
            </button>
            <button onClick={() => { if (window.confirm(`${selected.size} ajan kaydı silinsin mi?`)) bulkDelete.mutate() }}
                    disabled={bulkDelete.isPending} className="btn-ghost text-xs py-1.5 text-red-400 disabled:opacity-50">
              <Trash2 className="w-3.5 h-3.5" /> Sil
            </button>
          </div>
        </div>
      )}

      {}
      <div className="card p-0 overflow-visible">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-xs text-gray-500" style={{ borderBottom: '1px solid var(--line)' }}>
              <th className="px-4 py-3 w-10">
                <button onClick={toggleAll} className="text-gray-500 hover:text-blue-400 align-middle">
                  {allVisibleSelected ? <CheckSquare className="w-4 h-4 text-blue-400" /> : <Square className="w-4 h-4" />}
                </button>
              </th>
              <th className="text-left px-4 py-3 font-medium">Durum</th>
              <th className="text-left px-4 py-3 font-medium">Hostname</th>
              <th className="text-left px-4 py-3 font-medium">Grup</th>
              <th className="text-left px-4 py-3 font-medium">IP Adresi</th>
              <th className="text-left px-4 py-3 font-medium">OS</th>
              <th className="text-left px-4 py-3 font-medium">Sürüm</th>
              <th className="text-left px-4 py-3 font-medium">Son Görülme</th>
              <th className="px-4 py-3 w-12" />
            </tr>
          </thead>
          <tbody>
            {isLoading && <tr><td colSpan={9} className="text-center py-8 text-gray-500">Yükleniyor...</td></tr>}
            {!isLoading && filtered.length === 0 && (
              <tr>
                <td colSpan={9} className="text-center py-12">
                  <Monitor className="w-8 h-8 text-gray-700 mx-auto mb-2" />
                  <p className="text-gray-600 text-sm">{groupFilter ? 'Bu filtrede ajan yok' : 'Kayıtlı ajan bulunamadı'}</p>
                </td>
              </tr>
            )}
            {filtered.map(agent => {
              const isOnline = agent.status === 'active'
              const isBlocked = agent.status === 'blocked'
              const isPending = agent.status === 'pending_approval'
              const isSel = selected.has(agent.id)
              return (
                <tr key={agent.id} className={`table-row ${isSel ? 'bg-blue-500/5' : ''}`}>
                  <td className="px-4 py-2.5">
                    <button onClick={() => toggleOne(agent.id)} className="text-gray-600 hover:text-blue-400 align-middle">
                      {isSel ? <CheckSquare className="w-4 h-4 text-blue-400" /> : <Square className="w-4 h-4" />}
                    </button>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <Circle className={`w-2.5 h-2.5 fill-current ${isBlocked ? 'text-red-500' : isOnline ? 'text-green-500' : 'text-gray-600'}`} />
                      {isOnline ? <Wifi className="w-3 h-3 text-green-500/60" /> : <WifiOff className="w-3 h-3 text-gray-700" />}
                      <span className={`text-[10px] uppercase font-semibold tracking-wide ${isBlocked ? 'text-red-400' : isOnline ? 'text-green-400' : 'text-gray-500'}`}>
                        {isPending ? 'Onay Bekliyor' : isBlocked ? 'Engelli' : isOnline ? 'Aktif' : 'Pasif'}
                      </span>
                      {isPending && (
                        <button onClick={() => approve.mutate(agent.id)} disabled={approve.isPending}
                          title="Aynı hardware_id başka bir sertifikayla kayıt oldu; yalnızca makineyi tanıyorsanız onaylayın"
                          className="ml-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-amber-500/20 text-amber-300 hover:bg-amber-500/30 disabled:opacity-50">
                          Onayla
                        </button>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <Link to={`/agents/${agent.id}`} className="group inline-flex items-center gap-1 font-medium text-gray-200 hover:text-blue-400">
                      {agent.hostname}
                      <ChevronRight className="w-3 h-3 opacity-0 group-hover:opacity-100 transition-opacity" />
                    </Link>
                    {agent.hardware_id && (
                      <p className="text-xs text-gray-600 font-mono">{agent.hardware_id.slice(0, 16)}…</p>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-xs">
                    {agent.group ? (
                      <span className="chip !text-indigo-300 !border-indigo-500/30" style={{ background: 'rgba(99,102,241,0.12)' }}>{agent.group.name}</span>
                    ) : (
                      <span className="text-gray-600">—</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-gray-400 font-mono">{agent.ip_address || '—'}</td>
                  <td className="px-4 py-2.5 text-xs text-gray-400">{agent.os_version || '—'}</td>
                  <td className="px-4 py-2.5">
                    <span className="chip font-mono">v{agent.agent_version || '—'}</span>
                  </td>
                  <td className="px-4 py-2.5 text-xs text-gray-500">
                    {formatDistanceToNow(new Date(agent.last_seen), { addSuffix: true, locale: tr })}
                  </td>
                  <td className="px-4 py-2.5 text-right relative">
                    <button
                      onClick={() => setOpenMenu(openMenu === agent.id ? null : agent.id)}
                      className="btn-icon"
                      title="Yönet"
                    >
                      <MoreVertical className="w-4 h-4" />
                    </button>
                    {openMenu === agent.id && (
                      <>
                        <div className="fixed inset-0 z-10" onClick={() => setOpenMenu(null)} />
                        <div className="absolute right-2 top-full mt-1 rounded-lg shadow-elevated z-20 w-56 py-1 text-left animate-fade-in"
                             style={{ background: 'var(--s3)', border: '1px solid var(--line)' }}>
                          <button onClick={() => { setOpenMenu(null); restart.mutate(agent.id) }} disabled={!isOnline}
                            className="w-full px-3 py-2 text-xs text-left hover:bg-white/5 flex items-center gap-2 disabled:opacity-40 disabled:cursor-not-allowed">
                            <RotateCw className="w-3.5 h-3.5 text-blue-400" /><span className="text-gray-200">Yeniden Başlat</span>
                          </button>
                          <button onClick={() => { setOpenMenu(null); reload.mutate(agent.id) }} disabled={!isOnline}
                            className="w-full px-3 py-2 text-xs text-left hover:bg-white/5 flex items-center gap-2 disabled:opacity-40 disabled:cursor-not-allowed">
                            <Activity className="w-3.5 h-3.5 text-cyan-400" /><span className="text-gray-200">Yapılandırmayı Yeniden Yükle</span>
                          </button>
                          <button onClick={() => openUpdate(agent)} disabled={!isOnline}
                            className="w-full px-3 py-2 text-xs text-left hover:bg-white/5 flex items-center gap-2 disabled:opacity-40 disabled:cursor-not-allowed">
                            <Upload className="w-3.5 h-3.5 text-purple-400" /><span className="text-gray-200">Sürüm Yükselt…</span>
                          </button>
                          <Link to={`/agents/${agent.id}`} onClick={() => setOpenMenu(null)}
                            className="w-full px-3 py-2 text-xs text-left hover:bg-white/5 flex items-center gap-2">
                            <Monitor className="w-3.5 h-3.5 text-gray-400" /><span className="text-gray-200">Detayları Gör</span>
                          </Link>
                          <div className="my-1" style={{ borderTop: '1px solid var(--line)' }} />
                          <button onClick={() => { setOpenMenu(null); confirmShutdown(agent) }} disabled={!isOnline}
                            className="w-full px-3 py-2 text-xs text-left hover:bg-white/5 flex items-center gap-2 disabled:opacity-40 disabled:cursor-not-allowed">
                            <Power className="w-3.5 h-3.5 text-amber-400" /><span className="text-gray-200">Durdur</span>
                          </button>
                          <button onClick={() => { setOpenMenu(null); confirmDelete(agent) }}
                            className="w-full px-3 py-2 text-xs text-left hover:bg-white/5 flex items-center gap-2 text-red-400">
                            <Trash2 className="w-3.5 h-3.5" /><span>Kaydı Sil</span>
                          </button>
                        </div>
                      </>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      {}
      {assignModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="card max-w-md w-full space-y-4 animate-slide-up">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-display font-semibold text-white flex items-center gap-2">
                <Boxes className="w-5 h-5 text-blue-400" /> Gruba Ata
              </h2>
              <button onClick={() => setAssignModal(false)} className="btn-icon"><X className="w-4 h-4" /></button>
            </div>
            <p className="text-xs text-gray-500">{selected.size} ajan seçili. Hedef grubu seçin:</p>
            <select value={assignTarget} onChange={e => setAssignTarget(e.target.value)} className="select">
              <option value="">— Grup seçin —</option>
              {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
              <option value="0">⊘ Gruptan çıkar</option>
            </select>
            {groups.length === 0 && (
              <p className="text-xs text-amber-400">Henüz grup yok. Önce "Gruplar" sayfasından grup oluşturun.</p>
            )}
            <div className="flex justify-end gap-2 pt-1">
              <button onClick={() => setAssignModal(false)} className="btn-ghost">İptal</button>
              <button onClick={submitBulkAssign} disabled={bulkAssign.isPending || assignTarget === ''} className="btn-primary disabled:opacity-50">
                {bulkAssign.isPending ? 'Uygulanıyor...' : 'Uygula'}
              </button>
            </div>
          </div>
        </div>
      )}

      {}
      {updateModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="card max-w-md w-full space-y-4 animate-slide-up">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-display font-semibold text-white">Sürüm Yükseltme</h2>
                <p className="text-xs text-gray-500 mt-1">{updateModal.hostname} (v{updateModal.agent_version})</p>
              </div>
              <button onClick={() => setUpdateModal(null)} className="btn-icon"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 text-sm">
              <div>
                <label className="block text-xs text-gray-400 mb-1">Yeni binary URL (HTTPS)</label>
                <input type="url" value={updateForm.url} onChange={e => setUpdateForm(f => ({ ...f, url: e.target.value }))}
                  placeholder="https://artifacts.example.com/dlp-agent-1.0.1" className="input text-xs" />
              </div>
              <div>
                <label className="block text-xs text-gray-400 mb-1">Beklenen SHA-256</label>
                <input type="text" value={updateForm.sha} onChange={e => setUpdateForm(f => ({ ...f, sha: e.target.value.toLowerCase() }))}
                  placeholder="abc123..." className="input text-xs font-mono" />
                <p className="text-[10px] text-gray-600 mt-1">Agent indirilen binary'yi bu hash ile doğrular. Uyuşmazsa kurulum reddedilir.</p>
              </div>
              <div>
                <label className="block text-xs text-gray-400 mb-1">Hedef sürüm (opsiyonel)</label>
                <input type="text" value={updateForm.version} onChange={e => setUpdateForm(f => ({ ...f, version: e.target.value }))}
                  placeholder="1.0.1" className="input text-xs" />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button onClick={() => setUpdateModal(null)} className="btn-ghost">İptal</button>
              <button onClick={submitUpdate} disabled={update.isPending} className="btn-primary disabled:opacity-50">
                <Upload className="w-4 h-4" />
                {update.isPending ? 'Gönderiliyor...' : 'Komut Gönder'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
