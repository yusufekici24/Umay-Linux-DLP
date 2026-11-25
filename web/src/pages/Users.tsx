import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2, Shield, UserCheck, ShieldOff } from 'lucide-react'
import { usersAPI, rbacAPI, type User, type RBACRolesResponse } from '../api/client'

function roleColor(role: string): string {
  if (role === 'admin') return 'bg-purple-900/40 text-purple-400 border-purple-800'
  if (role === 'viewer') return 'bg-gray-800 text-gray-400 border-gray-700'
  return 'bg-blue-900/40 text-blue-400 border-blue-800'
}

export default function Users() {
  const qc = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ username: '', email: '', password: '', role: 'viewer' })

  const { data = [], isLoading } = useQuery<User[]>({
    queryKey: ['users'],
    queryFn: () => usersAPI.list().then(r => r.data),
  })

  const { data: rbac } = useQuery<RBACRolesResponse>({
    queryKey: ['rbac-roles'],
    queryFn: () => rbacAPI.listRoles().then(r => r.data),
  })
  const roles = rbac?.roles ?? []

  const create = useMutation({
    mutationFn: () => usersAPI.create(form),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['users'] }); setShowForm(false); setForm({ username: '', email: '', password: '', role: 'viewer' }) },
  })

  const mfaReset = useMutation({
    mutationFn: (id: string) => usersAPI.mfaReset(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['users'] }),
  })

  const del = useMutation({
    mutationFn: (id: string) => usersAPI.delete(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['users'] }),
  })

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-white">Kullanıcı Yönetimi</h1>
        <button onClick={() => setShowForm(true)} className="btn-primary flex items-center gap-2">
          <Plus className="w-4 h-4" /> Kullanıcı Ekle
        </button>
      </div>

      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-gray-800 text-xs text-gray-500">
              <th className="text-left px-4 py-3 font-medium">Kullanıcı</th>
              <th className="text-left px-4 py-3 font-medium">E-posta</th>
              <th className="text-left px-4 py-3 font-medium">Rol</th>
              <th className="text-left px-4 py-3 font-medium">Durum</th>
              <th className="text-left px-4 py-3 font-medium w-24"></th>
            </tr>
          </thead>
          <tbody>
            {isLoading && <tr><td colSpan={5} className="text-center py-8 text-gray-500">Yükleniyor...</td></tr>}
            {data.map(u => (
              <tr key={u.id} className="table-row">
                <td className="px-4 py-2.5">
                  <div className="flex items-center gap-2">
                    <div className="w-7 h-7 rounded-full bg-gray-800 border border-gray-700 flex items-center justify-center text-xs font-bold text-gray-300 uppercase">
                      {u.username[0]}
                    </div>
                    <span className="font-medium text-gray-200">{u.username}</span>
                  </div>
                </td>
                <td className="px-4 py-2.5 text-xs text-gray-400">{u.email || '—'}</td>
                <td className="px-4 py-2.5">
                  <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium border ${roleColor(u.role)}`}>
                    {u.role === 'admin' && <Shield className="w-3 h-3" />}
                    {u.role === 'analyst' && <UserCheck className="w-3 h-3" />}
                    {u.role}
                  </span>
                </td>
                <td className="px-4 py-2.5">
                  {u.active
                    ? <span className="badge-ok">Aktif</span>
                    : <span className="badge-critical">Pasif</span>}
                </td>
                <td className="px-4 py-2.5">
                  {u.mfa_enabled && (
                    <button
                      onClick={() => { if (window.confirm(`${u.username} için MFA sıfırlansın mı? Tüm oturumları kapanır.`)) mfaReset.mutate(u.id) }}
                      className="text-gray-600 hover:text-amber-400 transition-colors mr-2"
                      title="MFA sıfırla"
                    >
                      <ShieldOff className="w-4 h-4" />
                    </button>
                  )}
                  {u.username !== 'admin' && (
                    <button
                      onClick={() => del.mutate(u.id)}
                      className="text-gray-600 hover:text-red-400 transition-colors"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {}
      {showForm && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-gray-900 border border-gray-700 rounded-xl w-full max-w-sm">
            <div className="p-4 border-b border-gray-800">
              <h2 className="font-semibold text-white">Yeni Kullanıcı</h2>
            </div>
            <div className="p-4 space-y-3">
              <div><label className="block text-xs text-gray-400 mb-1">Kullanıcı Adı</label>
                <input type="text" value={form.username} onChange={e => setForm({...form, username: e.target.value})} className="input" /></div>
              <div><label className="block text-xs text-gray-400 mb-1">E-posta</label>
                <input type="email" value={form.email} onChange={e => setForm({...form, email: e.target.value})} className="input" /></div>
              <div><label className="block text-xs text-gray-400 mb-1">Şifre</label>
                <input type="password" value={form.password} onChange={e => setForm({...form, password: e.target.value})} className="input" /></div>
              <div><label className="block text-xs text-gray-400 mb-1">Rol</label>
                <select value={form.role} onChange={e => setForm({...form, role: e.target.value})} className="select">
                  {roles.map(r => (
                    <option key={r.name} value={r.name}>
                      {r.name}{r.description ? ` — ${r.description}` : ''}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="p-4 border-t border-gray-800 flex justify-end gap-2">
              <button onClick={() => setShowForm(false)} className="btn-ghost">İptal</button>
              <button onClick={() => create.mutate()} disabled={create.isPending} className="btn-primary">Oluştur</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
