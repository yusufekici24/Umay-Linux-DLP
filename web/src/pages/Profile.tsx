import { useEffect, useState } from 'react'
import { Copy, KeyRound, ShieldCheck } from 'lucide-react'
import { meAPI, storeSession, type MeResponse } from '../api/client'

const errMsg = (e: unknown) =>
  (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'İşlem başarısız'

export default function Profile() {
  const [me, setMe] = useState<MeResponse | null>(null)
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState<string[]>([])
  const [dis, setDis] = useState({ password: '', code: '' })
  const [pw, setPw] = useState({ old: '', next: '' })
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const reload = () => meAPI.get().then(r => setMe(r.data))
  useEffect(() => { reload() }, [])

  async function run(fn: () => Promise<void>, ok: string) {
    setMsg(null)
    try { await fn(); setMsg({ ok: true, text: ok }) } catch (e) { setMsg({ ok: false, text: errMsg(e) }) }
  }

  const startSetup = () => run(async () => { setSetup((await meAPI.mfaSetup()).data) }, 'Sırrı kimlik doğrulayıcıya ekleyip kodu girin')
  const enable = () => run(async () => {
    const { data } = await meAPI.mfaEnable(code)
    storeSession(data) // MFA kurulumu zorunluysa kısıtlı token yerine tam oturum
    setRecovery(data.recovery_codes ?? []); setSetup(null); setCode(''); await reload()
  }, 'MFA etkinleştirildi. Kurtarma kodlarını şimdi kaydedin, bir daha gösterilmez.')
  const disable = () => run(async () => {
    storeSession((await meAPI.mfaDisable(dis.password, dis.code)).data)
    setDis({ password: '', code: '' }); await reload()
  }, 'MFA kapatıldı')
  const changePw = () => run(async () => {
    storeSession((await meAPI.changePassword(pw.old, pw.next)).data) // diğer oturumlar kapanır
    setPw({ old: '', next: '' })
  }, 'Parola değiştirildi; diğer oturumlar kapatıldı')
  const copy = (t: string) => navigator.clipboard?.writeText(t)

  return (
    <div className="p-6 space-y-4 max-w-2xl">
      <h1 className="text-xl font-bold text-white">Profil ve Güvenlik</h1>
      {me?.mfa_setup_required && (
        <div className="text-xs p-3 rounded-lg border border-amber-800 text-amber-300 bg-amber-900/20">
          Yönetici hesapları için çok faktörlü doğrulama zorunlu. Devam etmek için MFA kurulumunu tamamlayın.
        </div>
      )}
      {msg && (
        <div className={`text-xs p-2 rounded-lg border ${msg.ok ? 'border-green-800 text-green-400 bg-green-900/20' : 'border-red-800 text-red-400 bg-red-900/20'}`}>{msg.text}</div>
      )}

      <div className="card p-4 space-y-3">
        <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2"><ShieldCheck className="w-4 h-4" /> Çok Faktörlü Doğrulama (TOTP)</h2>
        {recovery.length > 0 && (
          <div className="space-y-1.5">
            <div className="font-mono text-xs text-gray-200 grid grid-cols-2 gap-1">{recovery.map(c => <span key={c}>{c}</span>)}</div>
            <button onClick={() => copy(recovery.join('\n'))} className="btn-ghost border text-xs" style={{ borderColor: 'var(--line)' }}><Copy className="w-3.5 h-3.5" /> Kodları kopyala</button>
          </div>
        )}
        {me && !me.mfa_enabled && !setup && <button onClick={startSetup} className="btn-primary">MFA Kurulumunu Başlat</button>}
        {setup && (
          <div className="space-y-2">
            {[['Sır', setup.secret], ['otpauth URI', setup.uri]].map(([k, v]) => (
              <div key={k}>
                <label className="block text-xs text-gray-400 mb-1">{k}</label>
                <div className="flex gap-2">
                  <input readOnly value={v} className="input font-mono text-xs" />
                  <button onClick={() => copy(v)} className="btn-ghost border" style={{ borderColor: 'var(--line)' }} title="Kopyala"><Copy className="w-4 h-4" /></button>
                </div>
              </div>
            ))}
            <label className="block text-xs text-gray-400 mb-1">Uygulamadaki 6 haneli kod</label>
            <div className="flex gap-2">
              <input value={code} onChange={e => setCode(e.target.value)} className="input font-mono" inputMode="numeric" autoComplete="one-time-code" />
              <button onClick={enable} className="btn-primary">Etkinleştir</button>
            </div>
          </div>
        )}
        {me?.mfa_enabled && (
          <div className="space-y-2">
            <p className="text-xs text-green-400">MFA etkin.</p>
            <input type="password" placeholder="Parola" value={dis.password} onChange={e => setDis({ ...dis, password: e.target.value })} className="input" autoComplete="current-password" />
            <input placeholder="Kod veya kurtarma kodu" value={dis.code} onChange={e => setDis({ ...dis, code: e.target.value })} className="input font-mono" />
            <button onClick={disable} className="btn-ghost border" style={{ borderColor: 'var(--line)' }}>MFA'yı Kapat</button>
          </div>
        )}
      </div>

      {me && (!me.auth_source || me.auth_source === 'local') && (
        <div className="card p-4 space-y-2">
          <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2"><KeyRound className="w-4 h-4" /> Parola Değiştir</h2>
          <input type="password" placeholder="Mevcut parola" value={pw.old} onChange={e => setPw({ ...pw, old: e.target.value })} className="input" autoComplete="current-password" />
          <input type="password" placeholder="Yeni parola" value={pw.next} onChange={e => setPw({ ...pw, next: e.target.value })} className="input" autoComplete="new-password" />
          <p className="text-[11px] text-gray-600">En az 12 karakter; küçük/büyük harf, rakam, sembolden en az üçü; kullanıcı adını içeremez.</p>
          <button onClick={changePw} className="btn-primary">Parolayı Değiştir</button>
        </div>
      )}
    </div>
  )
}
