import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  ShieldCheck, Plus, Trash2, Users, Lock, Check, X, Save, AlertCircle,
} from 'lucide-react'
import { rbacAPI, type RBACRolesResponse, type RBACRole } from '../api/client'

export default function RoleManager() {
  const qc = useQueryClient()
  const [selected, setSelected] = useState<string | null>(null)
  const [draftScreens, setDraftScreens] = useState<string[] | null>(null)
  const [draftDesc, setDraftDesc] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [showNew, setShowNew] = useState(false)
  const [newForm, setNewForm] = useState({ name: '', description: '' })

  const { data } = useQuery<RBACRolesResponse>({
    queryKey: ['rbac-roles'],
    queryFn: () => rbacAPI.listRoles().then(r => r.data),
  })

  const roles = data?.roles ?? []
  const screens = data?.managed_screens ?? []
  const adminOnly = data?.admin_only_screens ?? []
  const current: RBACRole | undefined = roles.find(r => r.name === selected)

  // Seçim değişince taslağı sıfırla (render sırasında ayarlama; efekt gerektirmez)
  const [prevSelected, setPrevSelected] = useState(selected)
  if (prevSelected !== selected) {
    setPrevSelected(selected)
    if (current) { setDraftScreens(current.screens); setDraftDesc(current.description) }
  }

  const flash = (ok: boolean, text: string) => { setMsg({ ok, text }); setTimeout(() => setMsg(null), 4000) }

  const save = useMutation({
    mutationFn: () => rbacAPI.updateRole(selected!, { description: draftDesc ?? '', screens: draftScreens ?? [] }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['rbac-roles'] }); flash(true, 'Yetki grubu kaydedildi. Kullanıcılar tekrar girişte yeni yetkileri alır.') },
    onError: () => flash(false, 'Kaydedilemedi'),
  })
  const create = useMutation({
    mutationFn: () => rbacAPI.createRole({ name: newForm.name, description: newForm.description, screens: [] }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['rbac-roles'] }); setShowNew(false); setSelected(newForm.name.toLowerCase().trim()); setNewForm({ name: '', description: '' }); flash(true, 'Grup oluşturuldu — şimdi ekranları seçin') },
    onError: (e) => flash(false, (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Grup oluşturulamadı'),
  })
  const remove = useMutation({
    mutationFn: (name: string) => rbacAPI.deleteRole(name),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['rbac-roles'] }); setSelected(null); flash(true, 'Grup silindi') },
    onError: (e) => flash(false, (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Grup silinemedi'),
  })

  function toggleScreen(key: string) {
    setDraftScreens(prev => {
      const cur = new Set(prev ?? current?.screens ?? [])
      if (cur.has(key)) cur.delete(key); else cur.add(key)
      return [...cur]
    })
  }
  const dirty = current && draftScreens !== null &&
    (JSON.stringify([...draftScreens].sort()) !== JSON.stringify([...current.screens].sort()) || draftDesc !== current.description)

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between">
        <div>
          <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-400" /> Yetki Grupları
          </h2>
          <p className="text-xs text-gray-500 mt-1">
            Grup oluşturun ve her grubun hangi ekranları görebileceğini seçin. Kullanıcıları (Kullanıcılar ekranından)
            bu gruplara atarsınız. <b>admin</b> tüm ekranlara erişir; <b>{adminOnly.join(', ')}</b> yalnızca admin'e açıktır.
          </p>
        </div>
        <button onClick={() => { setShowNew(true); setNewForm({ name: '', description: '' }) }} className="btn-primary text-xs py-1.5 shrink-0">
          <Plus className="w-3.5 h-3.5" /> Yeni Grup
        </button>
      </div>

      {msg && (
        <div className={`text-xs p-2 rounded-lg border ${msg.ok ? 'border-green-800 text-green-400 bg-green-900/20' : 'border-red-800 text-red-400 bg-red-900/20'}`}>
          {msg.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Sol: grup listesi */}
        <div className="space-y-2">
          {roles.map(r => {
            const isSel = selected === r.name
            return (
              <button key={r.name} onClick={() => setSelected(r.name)}
                className={`w-full text-left rounded-lg p-3 border transition-all ${
                  isSel ? 'border-blue-500/50 bg-blue-500/10' : 'border-gray-700 hover:border-gray-600'
                }`} style={{ background: isSel ? undefined : 'var(--s1)' }}>
                <div className="flex items-center justify-between">
                  <span className="text-sm font-medium text-gray-200 capitalize">{r.name}</span>
                  {r.system && <span className="chip text-[10px] flex items-center gap-1"><Lock className="w-2.5 h-2.5" /> yerleşik</span>}
                </div>
                <p className="text-[11px] text-gray-500 mt-0.5 truncate">{r.description || 'Açıklama yok'}</p>
                <div className="flex items-center gap-3 mt-2 text-[11px] text-gray-500">
                  <span className="flex items-center gap-1"><Users className="w-3 h-3" /> {r.user_count} kullanıcı</span>
                  <span>{r.name === 'admin' ? 'tüm ekranlar' : `${r.screens.length} ekran`}</span>
                </div>
              </button>
            )
          })}
        </div>

        {/* Sağ: seçili grup detayı */}
        <div className="lg:col-span-2">
          {!current ? (
            <div className="card h-full flex items-center justify-center py-16 text-center">
              <div>
                <ShieldCheck className="w-8 h-8 text-gray-700 mx-auto mb-2" />
                <p className="text-sm text-gray-500">Düzenlemek için bir grup seçin</p>
              </div>
            </div>
          ) : current.name === 'admin' ? (
            <div className="card">
              <h3 className="text-sm font-semibold text-gray-200 mb-1 capitalize">admin</h3>
              <p className="text-xs text-gray-500">Yönetici grubu tüm ekranlara ve yönetim işlemlerine erişir. Bu grup değiştirilemez.</p>
            </div>
          ) : (
            <div className="card space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-gray-200 capitalize flex items-center gap-2">
                  {current.name}
                  {current.system && <span className="chip text-[10px] flex items-center gap-1"><Lock className="w-2.5 h-2.5" /> yerleşik</span>}
                </h3>
                {!current.system && (
                  <button
                    onClick={() => { if (window.confirm(`"${current.name}" grubu silinsin mi?`)) remove.mutate(current.name) }}
                    className="btn-icon hover:!text-red-400" title="Grubu sil"><Trash2 className="w-4 h-4" /></button>
                )}
              </div>

              <div>
                <label className="block text-xs text-gray-400 mb-1">Açıklama</label>
                <input value={draftDesc ?? ''} onChange={e => setDraftDesc(e.target.value)}
                  placeholder="Bu grubun amacı" className="input text-sm" />
              </div>

              <div>
                <label className="block text-xs text-gray-400 mb-2">Görebileceği ekranlar</label>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {screens.map(s => {
                    const on = (draftScreens ?? current.screens).includes(s.key)
                    return (
                      <button key={s.key} onClick={() => toggleScreen(s.key)}
                        className={`flex items-center gap-2 px-3 py-2 rounded-lg border text-xs transition-all ${
                          on ? 'border-blue-500/50 bg-blue-500/10 text-blue-200' : 'border-gray-700 text-gray-400 hover:border-gray-600'
                        }`}>
                        <span className={`w-4 h-4 rounded flex items-center justify-center shrink-0 ${on ? 'bg-blue-600' : 'border border-gray-600'}`}>
                          {on && <Check className="w-3 h-3 text-white" />}
                        </span>
                        {s.label}
                      </button>
                    )
                  })}
                </div>
                <p className="text-[11px] text-gray-600 mt-2 flex items-center gap-1">
                  <AlertCircle className="w-3 h-3" /> Yönetim ekranları ({adminOnly.join(', ')}) güvenlik için yalnızca admin'dedir.
                </p>
              </div>

              <div className="flex justify-end">
                <button onClick={() => save.mutate()} disabled={!dirty || save.isPending} className="btn-primary disabled:opacity-50">
                  <Save className="w-4 h-4" /> {save.isPending ? 'Kaydediliyor…' : 'Kaydet'}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {}
      {showNew && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-50 p-4" onClick={() => setShowNew(false)}>
          <div className="card max-w-md w-full space-y-4 animate-slide-up" onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-display font-semibold text-white">Yeni Yetki Grubu</h3>
              <button onClick={() => setShowNew(false)} className="btn-icon"><X className="w-4 h-4" /></button>
            </div>
            <div>
              <label className="block text-xs text-gray-400 mb-1">Grup Adı</label>
              <input value={newForm.name} onChange={e => setNewForm({ ...newForm, name: e.target.value })}
                placeholder="ornek: muhasebe-operator" className="input text-sm" autoFocus />
              <p className="text-[11px] text-gray-600 mt-1">Küçük harf, rakam, tire/alt çizgi (2-32 karakter).</p>
            </div>
            <div>
              <label className="block text-xs text-gray-400 mb-1">Açıklama (opsiyonel)</label>
              <input value={newForm.description} onChange={e => setNewForm({ ...newForm, description: e.target.value })}
                placeholder="Muhasebe departmanı operatörleri" className="input text-sm" />
            </div>
            <div className="flex justify-end gap-2">
              <button onClick={() => setShowNew(false)} className="btn-ghost">İptal</button>
              <button onClick={() => create.mutate()} disabled={create.isPending || !newForm.name.trim()} className="btn-primary disabled:opacity-50">
                {create.isPending ? 'Oluşturuluyor…' : 'Oluştur'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
