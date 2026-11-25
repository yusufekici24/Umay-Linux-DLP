import { useState, type FormEvent } from 'react'
import { Shield, Eye, EyeOff, AlertCircle, KeyRound, Lock, ArrowRight } from 'lucide-react'
import { useAuth } from '../hooks/useAuth'
import LoginBackground from '../components/LoginBackground'

export default function Login() {
  const { login, completeMfa, kerberosLogin } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPass, setShowPass] = useState(false)
  const [loading, setLoading] = useState(false)
  const [kerbLoading, setKerbLoading] = useState(false)
  const [error, setError] = useState('')
  const [ticket, setTicket] = useState('')
  const [code, setCode] = useState('')

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const d = await login(username, password)
      if (d.mfa_required) setTicket(d.mfa_ticket ?? '')
      else window.location.href = d.mfa_setup_required ? '/profile' : '/'
    } catch {
      setError('Hatalı kullanıcı adı veya şifre')
    } finally {
      setLoading(false)
    }
  }

  async function handleMfa(e: FormEvent) {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await completeMfa(ticket, code.trim())
      window.location.href = '/'
    } catch {
      setError('Geçersiz doğrulama kodu (süre dolduysa yeniden giriş yapın)')
    } finally {
      setLoading(false)
    }
  }

  async function handleKerberos() {
    setError('')
    setKerbLoading(true)
    try {
      const d = await kerberosLogin()
      if (d.mfa_required) setTicket(d.mfa_ticket ?? '')
      else window.location.href = d.mfa_setup_required ? '/profile' : '/'
    } catch (e: unknown) {
      const status = (e as { response?: { status?: number } })?.response?.status
      if (status === 503) setError('Kerberos bu sunucuda yapılandırılmamış')
      else setError('Kerberos ile giriş başarısız (tarayıcı SSO yapılandırmasını kontrol edin)')
    } finally {
      setKerbLoading(false)
    }
  }

  return (
    <div className="relative min-h-screen flex items-center justify-center px-4 overflow-hidden"
         style={{ background: 'radial-gradient(ellipse 90% 70% at 50% 0%, #0b1220, #05070c 70%)' }}>
      {/* Katmanlı canlı arka plan */}
      <div className="login-aurora" />
      <div className="login-grid" />
      <LoginBackground />
      <div className="login-scan" />
      {/* Vinyet */}
      <div className="absolute inset-0 pointer-events-none"
           style={{ background: 'radial-gradient(ellipse 60% 50% at 50% 45%, transparent, rgba(0,0,0,0.55))' }} />

      <div className="relative w-full max-w-[400px]" style={{ animation: 'login-rise 0.6s cubic-bezier(0.16,1,0.3,1) both' }}>
        {/* Marka */}
        <div className="flex flex-col items-center mb-7" style={{ animation: 'login-rise 0.6s 0.05s cubic-bezier(0.16,1,0.3,1) both' }}>
          <div className="login-logo w-16 h-16 rounded-2xl flex items-center justify-center mb-4"
               style={{ background: 'linear-gradient(135deg, #2563eb, #0ea5a4)' }}>
            <Shield className="w-8 h-8 text-white" />
          </div>
          <h1 className="text-[26px] font-display font-extrabold text-white tracking-tight">
            Linux<span style={{ color: '#38bdf8' }}>DLP</span>
          </h1>
          <p className="text-gray-500 text-[11px] mt-1.5 uppercase tracking-[0.28em]">Veri Sızıntısı Önleme</p>
        </div>

        {/* Giriş kartı */}
        <div className="login-card p-6" style={{ animation: 'login-rise 0.6s 0.12s cubic-bezier(0.16,1,0.3,1) both' }}>
          <div className="mb-5">
            <h2 className="text-sm font-semibold text-gray-100">Güvenli Oturum Açma</h2>
            <p className="text-xs text-gray-500 mt-0.5">Yönetim konsoluna erişmek için kimlik doğrulayın</p>
          </div>

          {ticket ? (
            <form onSubmit={handleMfa} className="space-y-4">
              {error && (
                <div className="flex items-center gap-2 p-3 bg-red-500/10 border border-red-500/25 rounded-lg text-red-400 text-sm animate-fade-in">
                  <AlertCircle className="w-4 h-4 flex-shrink-0" />
                  {error}
                </div>
              )}
              <div>
                <label className="block text-[11px] text-gray-400 mb-1.5 font-medium uppercase tracking-wider">Doğrulama Kodu</label>
                <input type="text" value={code} onChange={(e) => setCode(e.target.value)} className="input font-mono tracking-widest"
                       placeholder="123456" autoFocus autoComplete="one-time-code" inputMode="numeric" required />
                <p className="text-[11px] text-gray-600 mt-1.5">Kimlik doğrulayıcı uygulamadaki 6 haneli kod ya da bir kurtarma kodu.</p>
              </div>
              <button type="submit" disabled={loading} className="btn-primary w-full justify-center py-2.5">Doğrula</button>
              <button type="button" onClick={() => { setTicket(''); setCode(''); setError('') }} className="btn-ghost w-full justify-center">Geri</button>
            </form>
          ) : (<>
          <form onSubmit={handleSubmit} className="space-y-4">
            {error && (
              <div className="flex items-center gap-2 p-3 bg-red-500/10 border border-red-500/25 rounded-lg text-red-400 text-sm animate-fade-in">
                <AlertCircle className="w-4 h-4 flex-shrink-0" />
                {error}
              </div>
            )}

            <div>
              <label className="block text-[11px] text-gray-400 mb-1.5 font-medium uppercase tracking-wider">Kullanıcı Adı</label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="input"
                placeholder="admin"
                autoFocus
                autoComplete="username"
                required
              />
            </div>

            <div>
              <label className="block text-[11px] text-gray-400 mb-1.5 font-medium uppercase tracking-wider">Şifre</label>
              <div className="relative">
                <input
                  type={showPass ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="input pr-10"
                  placeholder="••••••••"
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPass(!showPass)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-300 transition-colors"
                  tabIndex={-1}
                >
                  {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="btn-primary w-full justify-center py-2.5 group"
            >
              {loading ? (
                <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
              ) : (
                <>Giriş Yap <ArrowRight className="w-4 h-4 transition-transform group-hover:translate-x-0.5" /></>
              )}
            </button>
          </form>

          <div className="flex items-center gap-3 my-4">
            <div className="flex-1 h-px" style={{ background: 'linear-gradient(90deg, transparent, var(--line))' }} />
            <span className="text-[10px] text-gray-600 uppercase tracking-[0.2em]">veya</span>
            <div className="flex-1 h-px" style={{ background: 'linear-gradient(90deg, var(--line), transparent)' }} />
          </div>

          <button
            type="button"
            onClick={handleKerberos}
            disabled={kerbLoading}
            className="btn-ghost w-full justify-center py-2.5 border"
            style={{ borderColor: 'var(--line)' }}
          >
            {kerbLoading ? (
              <div className="w-4 h-4 border-2 border-gray-500/30 border-t-gray-300 rounded-full animate-spin" />
            ) : (
              <><KeyRound className="w-4 h-4 text-amber-400" /> Kerberos / SSO ile Giriş</>
            )}
          </button>
          </>)}
        </div>

        {/* Güven satırı */}
        <div className="flex items-center justify-center gap-4 mt-5 text-[10px] text-gray-600"
             style={{ animation: 'login-rise 0.6s 0.2s cubic-bezier(0.16,1,0.3,1) both' }}>
          <span className="flex items-center gap-1.5">
            <span className="login-ticker-dot inline-block w-1.5 h-1.5 rounded-full bg-emerald-500" />
            Sistem Çevrimiçi
          </span>
          <span className="w-px h-3" style={{ background: 'var(--line)' }} />
          <span className="flex items-center gap-1"><Lock className="w-3 h-3" /> TLS 1.3 · mTLS</span>
          <span className="w-px h-3" style={{ background: 'var(--line)' }} />
          <span>ISO 27001</span>
        </div>
      </div>
    </div>
  )
}
