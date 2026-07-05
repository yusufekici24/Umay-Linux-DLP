import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, BookOpen, ToggleLeft, ToggleRight, Pencil, Trash2, Globe, Boxes, Monitor, FolderX, AppWindow, X, AlertCircle, Sparkles, ShieldCheck, CreditCard, Code, FileWarning, Usb } from 'lucide-react'
import { policiesAPI, agentsAPI, groupsAPI, type Policy, type PolicyRule, type Agent, type AgentGroup } from '../api/client'
import RuleBuilder from '../components/RuleBuilder'
import { pathToExclusion, POLICY_TEMPLATES, type PolicyTemplate } from '../lib/policyBlocks'

const TEMPLATE_ICONS: Record<string, typeof ShieldCheck> = {
  ShieldCheck, CreditCard, Code, FileWarning, Usb,
}

function TemplatePicker({ onClose, onPick }: { onClose: () => void; onPick: (t: PolicyTemplate) => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/60" />
      <div className="relative w-full max-w-2xl max-h-[85vh] overflow-y-auto login-card p-6"
           style={{ background: 'var(--s1)' }} onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-1">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-amber-400" /> Politika Şablonları
          </h2>
          <button onClick={onClose} className="btn-icon"><X className="w-4 h-4" /></button>
        </div>
        <p className="text-xs text-gray-500 mb-4">Hazır bir uyum senaryosu seçin; kurallar yüklenir, kaydetmeden önce düzenleyebilirsiniz.</p>
        <div className="grid sm:grid-cols-2 gap-3">
          {POLICY_TEMPLATES.map(t => {
            const Icon = TEMPLATE_ICONS[t.icon] ?? BookOpen
            return (
              <button key={t.key} onClick={() => onPick(t)}
                className="text-left p-4 rounded-xl border transition-all hover:border-blue-500/40 group"
                style={{ background: 'var(--s2)', borderColor: 'var(--line)' }}>
                <div className="flex items-center gap-2.5 mb-2">
                  <div className="w-9 h-9 rounded-lg flex items-center justify-center bg-blue-500/15 text-blue-400 group-hover:scale-105 transition-transform">
                    <Icon className="w-4.5 h-4.5" />
                  </div>
                  <span className="text-sm font-semibold text-gray-100">{t.name}</span>
                </div>
                <p className="text-xs text-gray-500 leading-relaxed">{t.desc}</p>
                <p className="text-[11px] text-blue-400/70 mt-2">{t.build().length} kural →</p>
              </button>
            )
          })}
        </div>
      </div>
    </div>
  )
}

type ScopeType = 'global' | 'group' | 'agent'

const ACTION_COLORS: Record<string, string> = {
  log:     'bg-gray-800 text-gray-400 border-gray-700',
  alert:   'bg-yellow-900/40 text-yellow-400 border-yellow-800',
  block:   'bg-red-900/40 text-red-400 border-red-800',
  notify:  'bg-blue-900/40 text-blue-400 border-blue-800',
  justify: 'bg-purple-900/40 text-purple-400 border-purple-800',
}

export interface PolicyExclusion {
  type: 'path' | 'pattern' | 'process'
  value: string
  label?: string
}

function newRule(): PolicyRule {
  return { id: crypto.randomUUID(), type: 'file_transfer', pattern: '', action: 'alert', builder: { blocks: [] } }
}

const PATH_EXAMPLE = '/home/*/.local'
const PATH_PLACEHOLDER = '/home/*/.local  veya  /var/cache'

export default function Policies() {
  const qc = useQueryClient()
  const [editing, setEditing] = useState<Partial<Policy & { exclusions: PolicyExclusion[] }> | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [showTemplates, setShowTemplates] = useState(false)
  const [scope, setScope]       = useState<ScopeType>('global')
  const [excDraft, setExcDraft] = useState('')
  const [procDraft, setProcDraft] = useState('')
  const [formError, setFormError] = useState<string | null>(null)

  const { data = [], isLoading } = useQuery<Policy[]>({
    queryKey: ['policies'],
    queryFn: () => policiesAPI.list().then(r => r.data),
  })

  const { data: agents = [] } = useQuery<Agent[]>({
    queryKey: ['agents'],
    queryFn: () => agentsAPI.list().then(r => r.data),
  })

  const { data: groups = [] } = useQuery<AgentGroup[]>({
    queryKey: ['groups'],
    queryFn: () => groupsAPI.list().then(r => r.data),
  })

  function mutationError(e: unknown): string {
    return (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Kaydedilemedi. Bağlantıyı kontrol edin.'
  }
  const create = useMutation({
    mutationFn: (p: any) => policiesAPI.create(p),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['policies'] }); closeForm() },
    onError: (e) => setFormError(mutationError(e)),
  })
  const update = useMutation({
    mutationFn: ({ id, data }: { id: number; data: any }) => policiesAPI.update(id, data),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['policies'] }); closeForm() },
    onError: (e) => setFormError(mutationError(e)),
  })
  const remove = useMutation({
    mutationFn: (id: number) => policiesAPI.delete(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['policies'] }),
  })
  const toggle = (p: Policy) => update.mutate({ id: p.id, data: { ...p, enabled: !p.enabled } })

  function confirmDelete(p: Policy) {
    if (window.confirm(`"${p.name}" politikası silinsin mi?\nBu politikadaki ${p.rules?.length ?? 0} kural kaldırılacak.`)) {
      remove.mutate(p.id)
    }
  }

  function closeForm() { setShowForm(false); setEditing(null); setExcDraft(''); setProcDraft(''); setFormError(null) }

  function startEdit(p: Policy) {
    setEditing({
      ...p,
      rules: Array.isArray(p.rules) ? [...p.rules] : [],
      exclusions: Array.isArray((p as any).exclusions) ? [...(p as any).exclusions] : [],
    })
    setScope(p.agent_id ? 'agent' : p.group_id ? 'group' : 'global')
    setShowForm(true)
  }

  function startNew() {
    setEditing({ name: '', enabled: true, agent_id: undefined, group_id: undefined, rules: [newRule()], exclusions: [] })
    setScope('global')
    setShowForm(true)
  }

  function save() {
    if (!editing) return
    setFormError(null)

    if (!(editing.name ?? '').trim()) {
      setFormError('Lütfen bir politika adı girin.')
      return
    }
    if (scope === 'group' && !(editing as any).group_id) {
      setFormError('Lütfen bir grup seçin.')
      return
    }
    if (scope === 'agent' && !(editing as any).agent_id) {
      setFormError('Lütfen bir ajan seçin.')
      return
    }
    
    const rules = (editing.rules ?? []).filter(r => (r.pattern ?? '').trim() !== '')
    if (rules.length === 0) {
      setFormError('En az bir kural ekleyin ve içine koşul (kutu) tanımlayın.')
      return
    }

    const payload = {
      ...editing,
      rules,
      exclusions: editing.exclusions ?? [],
      agent_id: scope === 'agent' ? ((editing as any).agent_id || null) : null,
      group_id: scope === 'group' ? ((editing as any).group_id ?? null) : null,
    }
    if (editing.id) {
      update.mutate({ id: editing.id as number, data: payload })
    } else {
      create.mutate(payload)
    }
  }

  function addExclusion(input: string) {
    const v = input.trim()
    if (!v) return
    const exc = pathToExclusion(v)
    setEditing(e => ({ ...e!, exclusions: [...((e as any)?.exclusions ?? []), exc] }))
    setExcDraft('')
  }
  function addProcessExclusion(input: string) {
    const v = input.trim()
    if (!v) return
    setEditing(e => ({ ...e!, exclusions: [...((e as any)?.exclusions ?? []), { type: 'process', value: v, label: v }] }))
    setProcDraft('')
  }
  function removeExclusion(idx: number) {
    setEditing(e => ({ ...e!, exclusions: ((e as any)?.exclusions ?? []).filter((_: any, j: number) => j !== idx) }))
  }

  const globalPolicies = data.filter(p => !p.agent_id && !p.group_id)
  const groupPolicies  = data.filter(p => p.group_id)
  const agentPolicies  = data.filter(p => p.agent_id)

  function agentName(agentId: string | null | undefined): string {
    if (!agentId) return 'Global'
    const a = agents.find(a => a.id === agentId)
    return a ? a.hostname : agentId.slice(0, 8) + '…'
  }
  function groupName(groupId: number | null | undefined): string {
    if (!groupId) return 'Grup'
    const g = groups.find(g => g.id === groupId)
    return g ? g.name : `Grup #${groupId}`
  }

  return (
    <div className="p-6 space-y-4 animate-fade-in">
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-display font-bold text-white tracking-tight">DLP Politikaları</h1>
          <p className="text-gray-500 text-sm mt-1">Kapsam: Global · Grup · Ajan — kurallar ilgili istemcilere otomatik uygulanır</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => setShowTemplates(true)} className="btn-ghost border" style={{ borderColor: 'var(--line)' }}>
            <Sparkles className="w-4 h-4 text-amber-400" /> Şablonlar
          </button>
          <button onClick={startNew} className="btn-primary">
            <Plus className="w-4 h-4" /> Yeni Politika
          </button>
        </div>
      </div>

      {showTemplates && (
        <TemplatePicker
          onClose={() => setShowTemplates(false)}
          onPick={(t) => {
            setShowTemplates(false)
            setEditing({ name: t.name, enabled: true, agent_id: undefined, group_id: undefined, rules: t.build(), exclusions: [] })
            setScope('global')
            setShowForm(true)
          }}
        />
      )}

      {}
      {isLoading && <div className="text-gray-500 text-sm">Yükleniyor...</div>}

      {}
      {globalPolicies.length > 0 && (
        <div className="space-y-2">
          <p className="text-xs text-gray-500 uppercase tracking-wider px-1 flex items-center gap-1.5"><Globe className="w-3.5 h-3.5" /> Global (tüm ajanlar)</p>
          {globalPolicies.map(p => <PolicyCard key={p.id} p={p} onEdit={startEdit} onToggle={toggle} onDelete={confirmDelete} scopeLabel="Global" />)}
        </div>
      )}

      {}
      {groupPolicies.length > 0 && (
        <div className="space-y-2 mt-4">
          <p className="text-xs text-gray-500 uppercase tracking-wider px-1 flex items-center gap-1.5"><Boxes className="w-3.5 h-3.5" /> Grup Özgü</p>
          {groupPolicies.map(p => <PolicyCard key={p.id} p={p} onEdit={startEdit} onToggle={toggle} onDelete={confirmDelete} scopeLabel={groupName(p.group_id)} />)}
        </div>
      )}

      {}
      {agentPolicies.length > 0 && (
        <div className="space-y-2 mt-4">
          <p className="text-xs text-gray-500 uppercase tracking-wider px-1 flex items-center gap-1.5"><Monitor className="w-3.5 h-3.5" /> Ajan Özgü</p>
          {agentPolicies.map(p => <PolicyCard key={p.id} p={p} onEdit={startEdit} onToggle={toggle} onDelete={confirmDelete} scopeLabel={agentName(p.agent_id)} />)}
        </div>
      )}

      {!isLoading && data.length === 0 && (
        <div className="card text-center py-8 text-gray-600">
          <BookOpen className="w-8 h-8 mx-auto mb-2 text-gray-700" />
          <p>Politika bulunamadı. Yeni bir politika oluşturun.</p>
        </div>
      )}

      {}
      {showForm && editing && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-50 p-4 animate-fade-in"
             onClick={closeForm}>
          <div
            className="w-full max-w-3xl max-h-[90vh] flex flex-col rounded-2xl overflow-hidden shadow-elevated animate-slide-up"
            style={{ background: 'var(--s2)', border: '1px solid var(--line)' }}
            onClick={e => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-5 h-14 shrink-0" style={{ borderBottom: '1px solid var(--line)' }}>
              <h2 className="font-display font-semibold text-white flex items-center gap-2">
                <BookOpen className="w-4 h-4 text-blue-400" />
                {editing.id ? 'Politikayı Düzenle' : 'Yeni Politika'}
              </h2>
              <button onClick={closeForm} className="btn-icon" title="Kapat (dışarı tıklayarak da kapatabilirsiniz)">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-5 overflow-y-auto">

              {}
              <div>
                <label className="block text-xs text-gray-400 mb-1.5">Politika Adı</label>
                <input
                  type="text"
                  value={editing.name ?? ''}
                  onChange={e => setEditing({ ...editing, name: e.target.value })}
                  className="input"
                  placeholder="Hassas Veri Politikası"
                />
              </div>

              {}
              <div>
                <label className="block text-xs text-gray-400 mb-1.5">Kapsam</label>
                <div className="grid grid-cols-3 gap-2 mb-2">
                  {([
                    { key: 'global', label: 'Global', icon: Globe, hint: 'Tüm ajanlar' },
                    { key: 'group',  label: 'Grup',   icon: Boxes, hint: 'Seçili grup' },
                    { key: 'agent',  label: 'Ajan',   icon: Monitor, hint: 'Tek ajan' },
                  ] as const).map(opt => (
                    <button
                      key={opt.key}
                      type="button"
                      onClick={() => { setScope(opt.key); setEditing({ ...editing, agent_id: undefined, group_id: undefined } as any) }}
                      className={`flex flex-col items-center gap-1 px-2 py-2.5 rounded-lg border text-xs transition-all ${
                        scope === opt.key
                          ? 'border-blue-500/50 bg-blue-500/10 text-blue-300'
                          : 'border-gray-700 text-gray-400 hover:border-gray-600'
                      }`}
                    >
                      <opt.icon className="w-4 h-4" />
                      <span className="font-medium">{opt.label}</span>
                      <span className="text-[10px] text-gray-500">{opt.hint}</span>
                    </button>
                  ))}
                </div>
                {scope === 'group' && (
                  <select
                    value={(editing as any).group_id ?? ''}
                    onChange={e => setEditing({ ...editing, group_id: e.target.value ? Number(e.target.value) : undefined } as any)}
                    className="select w-full"
                  >
                    <option value="">— Grup seçin —</option>
                    {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
                  </select>
                )}
                {scope === 'agent' && (
                  <select
                    value={(editing as any).agent_id ?? ''}
                    onChange={e => setEditing({ ...editing, agent_id: e.target.value || undefined } as any)}
                    className="select w-full"
                  >
                    <option value="">— Ajan seçin —</option>
                    {agents.map(a => <option key={a.id} value={a.id}>{a.hostname}</option>)}
                  </select>
                )}
              </div>

              {}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <div>
                    <p className="text-sm font-medium text-gray-300">Kurallar</p>
                    <p className="text-[11px] text-gray-600">Her kural: bir işlem seçin → koşulları (kutuları) ekleyin → aksiyonu belirleyin</p>
                  </div>
                  <button
                    onClick={() => setEditing({ ...editing, rules: [...(editing.rules ?? []), newRule()] })}
                    className="btn-ghost text-xs py-1"
                  >
                    <Plus className="w-3.5 h-3.5" /> Kural Ekle
                  </button>
                </div>

                <div className="space-y-3">
                  {(editing.rules ?? []).map((rule, i) => (
                    <RuleBuilder
                      key={rule.id || i}
                      rule={rule}
                      index={i}
                      onChange={r => setEditing({ ...editing, rules: editing.rules?.map((x, j) => j === i ? r : x) })}
                      onDelete={() => setEditing({ ...editing, rules: editing.rules?.filter((_, j) => j !== i) })}
                    />
                  ))}
                  {(editing.rules ?? []).length === 0 && (
                    <p className="text-xs text-gray-600 py-3 text-center rounded-lg border border-dashed border-gray-700">
                      Henüz kural yok. "Kural Ekle" ile başlayın.
                    </p>
                  )}
                </div>
              </div>

              {}
              {(() => {
                const exclusions: PolicyExclusion[] = (editing as any).exclusions ?? []
                return (
                  <div className="rounded-xl p-4" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
                    <div className="flex items-center gap-2 mb-1">
                      <FolderX className="w-4 h-4 text-gray-400" />
                      <p className="text-sm font-medium text-gray-300">Hariç Tutulan Konumlar</p>
                    </div>
                    <p className="text-[11px] text-gray-600 mb-3">
                      Bu klasörlerden gelen olaylar <b>tamamen yok sayılır</b> (kurallar bu yollarda çalışmaz).
                      Joker için yıldız kullanın — örn. <span className="font-mono">{PATH_EXAMPLE}</span> her kullanıcının .local klasörünü kapsar.
                    </p>

                    {exclusions.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 mb-3">
                        {exclusions.map((exc, i) => (
                          <span key={i} className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-md border"
                            style={{ background: 'var(--s2)', borderColor: 'var(--line)' }}>
                            {exc.type === 'process'
                              ? <AppWindow className="w-3 h-3 text-purple-400" />
                              : <FolderX className="w-3 h-3 text-gray-500" />}
                            <span className="font-mono text-gray-300">{exc.label || exc.value}</span>
                            <button onClick={() => removeExclusion(i)} className="text-gray-600 hover:text-red-400"><X className="w-3 h-3" /></button>
                          </span>
                        ))}
                      </div>
                    )}

                    <div className="flex gap-2">
                      <input
                        value={excDraft}
                        onChange={e => setExcDraft(e.target.value)}
                        onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); addExclusion(excDraft) } }}
                        placeholder={PATH_PLACEHOLDER}
                        className="input text-xs font-mono flex-1"
                      />
                      <button onClick={() => addExclusion(excDraft)} className="btn-ghost text-xs py-1.5">
                        <Plus className="w-3.5 h-3.5" /> Konum Ekle
                      </button>
                    </div>

                    <div className="flex gap-2 mt-2">
                      <input
                        value={procDraft}
                        onChange={e => setProcDraft(e.target.value)}
                        onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); addProcessExclusion(procDraft) } }}
                        placeholder="Uygulama hariç tut (örn. firefox)"
                        className="input text-xs flex-1"
                      />
                      <button onClick={() => addProcessExclusion(procDraft)} className="btn-ghost text-xs py-1.5">
                        <AppWindow className="w-3.5 h-3.5" /> Uygulama Ekle
                      </button>
                    </div>
                  </div>
                )
              })()}

            </div>

            <div className="px-5 py-3 shrink-0 space-y-2" style={{ borderTop: '1px solid var(--line)', background: 'var(--s1)' }}>
              {formError && (
                <div className="flex items-center gap-2 text-xs px-3 py-2 rounded-lg bg-red-500/10 text-red-400 border border-red-500/25">
                  <AlertCircle className="w-3.5 h-3.5 shrink-0" /> {formError}
                </div>
              )}
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-2 text-xs text-gray-400 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={editing.enabled ?? true}
                    onChange={e => setEditing({ ...editing, enabled: e.target.checked })}
                    className="w-4 h-4 accent-blue-600"
                  />
                  Politika etkin
                </label>
                <div className="flex gap-2">
                  <button onClick={closeForm} className="btn-ghost">İptal</button>
                  <button
                    onClick={save}
                    disabled={create.isPending || update.isPending}
                    className="btn-primary disabled:opacity-50"
                  >
                    {(create.isPending || update.isPending) ? 'Kaydediliyor…' : (editing.id ? 'Değişiklikleri Kaydet' : 'Politikayı Oluştur')}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function PolicyCard({ p, onEdit, onToggle, onDelete, scopeLabel }: {
  p: Policy
  onEdit: (p: Policy) => void
  onToggle: (p: Policy) => void
  onDelete: (p: Policy) => void
  scopeLabel: string
}) {
  const exclusions: PolicyExclusion[] = Array.isArray((p as any).exclusions) ? (p as any).exclusions : []
  const scopeStyle = p.agent_id
    ? 'bg-blue-500/10 text-blue-400 border-blue-500/25'
    : p.group_id
      ? 'bg-indigo-500/10 text-indigo-300 border-indigo-500/25'
      : 'bg-gray-800 text-gray-500 border-gray-700'

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center gap-3">
          <button onClick={() => onToggle(p)} className="text-gray-400 hover:text-white transition-colors">
            {p.enabled
              ? <ToggleRight className="w-6 h-6 text-green-400" />
              : <ToggleLeft  className="w-6 h-6 text-gray-600" />}
          </button>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="font-medium text-white text-sm">{p.name}</h3>
              <span className={`text-xs px-1.5 py-0.5 rounded border ${scopeStyle}`}>
                {scopeLabel}
              </span>
            </div>
            <p className="text-xs text-gray-500">
              v{p.version} · {p.rules?.length ?? 0} kural
              {exclusions.length > 0 && ` · ${exclusions.length} dışlama`}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-1">
          <button onClick={() => onEdit(p)} className="btn-ghost py-1 px-2" title="Düzenle">
            <Pencil className="w-3.5 h-3.5" />
          </button>
          <button onClick={() => onDelete(p)} className="btn-ghost py-1 px-2 text-gray-500 hover:text-red-400" title="Sil">
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {(p.rules ?? []).map((r, i) => (
          <div key={r.id || i} className="flex items-center gap-1.5 bg-gray-800 rounded-md px-2 py-1 border border-gray-700">
            <span className="text-xs text-gray-400">{r.type.replace(/_/g,' ')}</span>
            <span className="text-gray-600">·</span>
            <span className="text-xs text-gray-500 font-mono truncate max-w-[100px]">{r.pattern || '*'}</span>
            <span className={`text-xs px-1.5 py-0.5 rounded border ${ACTION_COLORS[r.action] ?? ACTION_COLORS.log}`}>
              {r.action}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
