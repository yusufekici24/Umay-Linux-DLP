import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Save, TestTube, Users, Bell, Database, Cpu, Shield, Download, RefreshCw, Terminal, KeyRound, Upload, CheckCircle2, ShieldCheck, BadgeCheck } from 'lucide-react'
import { settingsAPI, ldapAPI, agentPackageAPI, notifyAPI, kerberosAPI, licenseAPI, type AppSetting } from '../api/client'
import RoleManager from '../components/RoleManager'

type Section = 'general' | 'rbac' | 'ldap' | 'kerberos' | 'notifications' | 'features' | 'retention' | 'agent' | 'license'

function SettingRow({ label, settingKey, value, onChange, type = 'text', hint }: {
  label: string; settingKey: string; value: string; onChange: (k: string, v: string) => void;
  type?: 'text' | 'password' | 'toggle' | 'number'; hint?: string
}) {
  if (type === 'toggle') {
    return (
      <div className="flex items-center justify-between py-2">
        <div>
          <p className="text-sm text-gray-200">{label}</p>
          {hint && <p className="text-xs text-gray-500 mt-0.5">{hint}</p>}
        </div>
        <button
          onClick={() => onChange(settingKey, value === 'true' ? 'false' : 'true')}
          className={`w-10 h-5 rounded-full transition-colors relative ${value === 'true' ? 'bg-blue-600' : 'bg-gray-700'}`}
        >
          <div className={`w-4 h-4 bg-white rounded-full absolute top-0.5 transition-all ${value === 'true' ? 'left-5' : 'left-0.5'}`} />
        </button>
      </div>
    )
  }
  return (
    <div className="space-y-1">
      <label className="block text-xs text-gray-400">{label}</label>
      <input
        type={type}
        value={value}
        onChange={e => onChange(settingKey, e.target.value)}
        className="input text-xs"
        placeholder={hint}
      />
    </div>
  )
}

type UsbAllow = { vid_pid: string; serial?: string }
type UsbControl = { mode: string; allowlist: UsbAllow[]; usb_write?: string; fanotify_fail?: string }

function parseUsbControl(v: string | undefined): UsbControl {
  try {
    const c = JSON.parse(v || '')
    return { mode: 'off', allowlist: [], ...c }
  } catch {
    return { mode: 'off', allowlist: [] }
  }
}

function UsbControlEditor({ value, onChange }: { value: string | undefined; onChange: (k: string, v: string) => void }) {
  const c = parseUsbControl(value)
  const save = (n: UsbControl) => onChange('usb_control', JSON.stringify(n))
  const sel = 'input text-xs'
  return (
    <div className="space-y-3">
      <h2 className="text-sm font-semibold text-gray-300">USB Aygıt Denetimi</h2>
      <p className="text-xs text-gray-500">
        İzin listesinde olmayan USB depolama aygıtları: engelle (yetkisizleştir) veya salt okunur yap.
        Liste satırı <span className="font-mono">vid:pid</span> (hex) ve isteğe bağlı seri no (tam eşleşme).
      </p>
      <select className={sel} value={c.mode} onChange={e => save({ ...c, mode: e.target.value })}>
        <option value="off">Kapalı</option>
        <option value="audit">Yalnızca denetim</option>
        <option value="block_unlisted">Listede olmayanı engelle</option>
        <option value="readonly_unlisted">Listede olmayanı salt okunur yap</option>
      </select>
      {c.allowlist.map((e, i) => (
        <div key={i} className="flex gap-2">
          <input className="input text-xs font-mono" placeholder="0781:5581" value={e.vid_pid}
            onChange={ev => save({ ...c, allowlist: c.allowlist.map((x, j) => j === i ? { ...x, vid_pid: ev.target.value } : x) })} />
          <input className="input text-xs" placeholder="seri no (isteğe bağlı)" value={e.serial ?? ''}
            onChange={ev => save({ ...c, allowlist: c.allowlist.map((x, j) => j === i ? { ...x, serial: ev.target.value } : x) })} />
          <button className="text-xs text-red-400" onClick={() => save({ ...c, allowlist: c.allowlist.filter((_, j) => j !== i) })}>Sil</button>
        </div>
      ))}
      <button className="text-xs text-blue-400" onClick={() => save({ ...c, allowlist: [...c.allowlist, { vid_pid: '' }] })}>+ Aygıt ekle</button>
      <div className="flex items-center gap-2">
        <label className="text-xs text-gray-400">Tüm USB ortamına yazma (fanotify)</label>
        <select className={sel} value={c.usb_write ?? 'allow'} onChange={e => save({ ...c, usb_write: e.target.value })}>
          <option value="allow">İzin ver</option>
          <option value="block">Engelle (içerikten bağımsız)</option>
        </select>
        <select className={sel} value={c.fanotify_fail ?? 'open'} onChange={e => save({ ...c, fanotify_fail: e.target.value })}>
          <option value="open">Belirsizse izin ver</option>
          <option value="closed">Belirsizse reddet</option>
        </select>
      </div>
    </div>
  )
}

export default function Settings() {
  const qc = useQueryClient()
  const [section, setSection] = useState<Section>('general')
  const [changes, setChanges] = useState<Record<string, string>>({})
  const [ldapTesting, setLdapTesting] = useState(false)
  const [ldapResult, setLdapResult] = useState<{ ok: boolean; msg: string } | null>(null)
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)
  const [tokenMsg, setTokenMsg] = useState<string | null>(null)
  const [notifyMsg, setNotifyMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [testingNotify, setTestingNotify] = useState<'email' | 'webhook' | null>(null)
  const [keytabMsg, setKeytabMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const { data: kerbStatus, refetch: refetchKerb } = useQuery({
    queryKey: ['kerberos-status'],
    queryFn: () => kerberosAPI.status().then(r => r.data),
    enabled: section === 'kerberos',
  })

  async function handleKeytabUpload(file: File) {
    setKeytabMsg(null)
    try {
      const buf = await file.arrayBuffer()
      const bytes = new Uint8Array(buf)
      let bin = ''
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
      const b64 = btoa(bin)
      await kerberosAPI.uploadKeytab(b64)
      setKeytabMsg({ ok: true, text: 'Keytab başarıyla yüklendi' })
      refetchKerb()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      setKeytabMsg({ ok: false, text: msg ?? 'Keytab yüklenemedi (geçersiz dosya olabilir)' })
    }
  }

  const { data: rawSettings = [] } = useQuery<AppSetting[]>({
    queryKey: ['settings'],
    queryFn: () => settingsAPI.list().then(r => r.data),
  })

  const { data: packageInfo } = useQuery({
    queryKey: ['agent-package-info'],
    queryFn: () => agentPackageAPI.info().then(r => r.data),
    enabled: section === 'agent',
    retry: false,
  })

  const { data: licenseInfo, refetch: refetchLicense } = useQuery({
    queryKey: ['license'],
    queryFn: () => licenseAPI.get().then(r => r.data),
    enabled: section === 'license',
    retry: false,
  })
  const [licMsg, setLicMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [licUploading, setLicUploading] = useState(false)

  async function uploadLicense(file: File) {
    setLicMsg(null)
    setLicUploading(true)
    try {
      const content = await file.text()
      await licenseAPI.upload(content)
      setLicMsg({ ok: true, text: 'Lisans yüklendi ve etkinleştirildi.' })
      refetchLicense()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      setLicMsg({ ok: false, text: msg ?? 'Lisans yüklenemedi.' })
    } finally {
      setLicUploading(false)
    }
  }

  const settings: Record<string, string> = {}
  rawSettings.forEach(s => { settings[s.key] = s.value })
  const merged = { ...settings, ...changes }

  const save = useMutation({
    mutationFn: () => settingsAPI.update(changes),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['settings'] }); setChanges({}) },
  })

  function set(key: string, val: string) {
    setChanges(prev => ({ ...prev, [key]: val }))
  }

  async function testLdap() {
    setLdapTesting(true); setLdapResult(null)
    try {
      await ldapAPI.test()
      setLdapResult({ ok: true, msg: 'LDAP bağlantısı başarılı' })
    } catch {
      setLdapResult({ ok: false, msg: 'LDAP bağlantısı başarısız' })
    } finally {
      setLdapTesting(false)
    }
  }

  async function downloadPackage() {
    setDownloading(true)
    setDownloadError(null)
    try {
      const res = await agentPackageAPI.download()
      const url = URL.createObjectURL(new Blob([res.data], { type: 'application/zip' }))
      const a = document.createElement('a')
      a.href = url
      a.download = 'dlp-agent-package.zip'
      a.click()
      URL.revokeObjectURL(url)
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      setDownloadError(msg ?? 'İndirme başarısız. server_external_ip ayarını kontrol edin.')
    } finally {
      setDownloading(false)
    }
  }

  async function regenerateToken() {
    setTokenMsg(null)
    try {
      await agentPackageAPI.regenerateToken()
      setTokenMsg('Token yenilendi. Yeni paket indirdiğinizde güncel token kullanılacak.')
    } catch {
      setTokenMsg('Token yenileme başarısız.')
    }
  }

  
  async function testNotify(kind: 'email' | 'webhook') {
    setNotifyMsg(null)
    setTestingNotify(kind)
    try {
      if (Object.keys(changes).length > 0) {
        await settingsAPI.update(changes)
        setChanges({})
        qc.invalidateQueries({ queryKey: ['settings'] })
      }
      const res = kind === 'email' ? await notifyAPI.testEmail() : await notifyAPI.testWebhook()
      setNotifyMsg({ ok: true, text: res.data.message })
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      setNotifyMsg({ ok: false, text: msg ?? 'Test başarısız' })
    } finally {
      setTestingNotify(null)
    }
  }

  const sections: Array<{ key: Section; label: string; icon: React.ElementType }> = [
    { key: 'agent',         label: 'Agent Dağıtımı', icon: Download },
    { key: 'general',       label: 'Genel',           icon: Cpu },
    { key: 'rbac',          label: 'Yetkiler',        icon: ShieldCheck },
    { key: 'ldap',          label: 'LDAP / AD',       icon: Users },
    { key: 'kerberos',      label: 'Kerberos / SSO',  icon: KeyRound },
    { key: 'notifications', label: 'Bildirimler',     icon: Bell },
    { key: 'features',      label: 'Özellikler',      icon: Shield },
    { key: 'retention',     label: 'Saklama',         icon: Database },
    { key: 'license',       label: 'Lisans',          icon: BadgeCheck },
  ]

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-white">Ayarlar</h1>
        {Object.keys(changes).length > 0 && (
          <button onClick={() => save.mutate()} disabled={save.isPending} className="btn-primary flex items-center gap-2">
            <Save className="w-4 h-4" />
            {Object.keys(changes).length} değişikliği kaydet
          </button>
        )}
      </div>

      <div className="flex gap-4">
        {}
        <div className="w-40 space-y-0.5 shrink-0">
          {sections.map(s => (
            <button
              key={s.key}
              onClick={() => setSection(s.key)}
              className={`sidebar-item w-full ${section === s.key ? 'active' : ''}`}
            >
              <s.icon className="w-4 h-4 shrink-0" />
              {s.label}
            </button>
          ))}
        </div>

        {}
        <div className="flex-1 card space-y-4">

          {section === 'agent' && (
            <>
              <h2 className="text-sm font-semibold text-gray-300">Agent Dağıtımı</h2>
              <p className="text-xs text-gray-500">
                Sunucu IP adresini girin, paketi indirin ve hedef makinelere dağıtın. 1000 makineye
                tek komutla kurulum yapılabilir — token veya sertifika yönetimi gerekmez.
              </p>

              {}
              <div className="text-xs rounded-lg border border-gray-800 bg-gray-900/40 px-3 py-2 flex items-center justify-between">
                <span className="text-gray-400">Sunucudaki agent paketi</span>
                {packageInfo ? (
                  <span className="text-gray-300 font-mono">
                    v{packageInfo.version} · {(packageInfo.size_bytes / (1024 * 1024)).toFixed(1)} MB ·{' '}
                    {new Date(packageInfo.modified_at).toLocaleString('tr-TR')}
                  </span>
                ) : (
                  <span className="text-gray-500">paket bulunamadı — önce ./scripts/deploy.sh --agent çalıştırın</span>
                )}
              </div>

              {}
              <SettingRow
                label="Sunucu Dış IP / Hostname"
                settingKey="server_external_ip"
                value={merged.server_external_ip ?? ''}
                onChange={set}
                hint="Örn: 10.0.0.1 veya dlp.sirket.com"
              />
              <div className="grid grid-cols-2 gap-3">
                <SettingRow label="Agent Port (mTLS)" settingKey="server_agent_port" value={merged.server_agent_port ?? '8443'} onChange={set} type="number" />
                <SettingRow label="Admin Port" settingKey="server_admin_port" value={merged.server_admin_port ?? '9443'} onChange={set} type="number" />
              </div>

              {}
              <div className="flex gap-3 pt-1">
                {Object.keys(changes).length > 0 && (
                  <button onClick={() => save.mutate()} disabled={save.isPending} className="btn-primary flex items-center gap-2 text-sm">
                    <Save className="w-4 h-4" />
                    Kaydet
                  </button>
                )}
                <button
                  onClick={downloadPackage}
                  disabled={downloading}
                  className="btn-primary flex items-center gap-2 text-sm bg-green-700 hover:bg-green-600 border-green-600"
                >
                  <Download className="w-4 h-4" />
                  {downloading ? 'Hazırlanıyor...' : 'Agent Paketini İndir (.zip)'}
                </button>
              </div>

              {downloadError && (
                <div className="text-xs p-2 rounded-lg border border-red-800 text-red-400 bg-red-900/20">
                  {downloadError}
                </div>
              )}

              {}
              <div className="border border-gray-800 rounded-lg overflow-hidden mt-4">
                <div className="flex items-center gap-2 px-3 py-2 bg-gray-800/60 border-b border-gray-800">
                  <Terminal className="w-3.5 h-3.5 text-gray-400" />
                  <span className="text-xs text-gray-400 font-medium">Kurulum Talimatları</span>
                </div>
                <div className="p-3 space-y-3 text-xs text-gray-400">
                  <div>
                    <p className="text-gray-300 font-medium mb-1">1. ZIP'i indirin ve açın</p>
                    <pre className="bg-gray-900 rounded p-2 text-gray-400 overflow-x-auto">
{`unzip dlp-agent-package.zip
# İçerik:
#   dlp-agent.deb     ← kurulum paketi
#   setup.conf        ← sunucu bilgileri (otomatik dolu)
#   README.txt        ← kılavuz`}
                    </pre>
                  </div>
                  <div>
                    <p className="text-gray-300 font-medium mb-1">2. Hedef makineye kopyalayın</p>
                    <pre className="bg-gray-900 rounded p-2 text-gray-400 overflow-x-auto">
{`scp dlp-agent.deb setup.conf root@HEDEF_IP:/etc/dlp-agent/`}
                    </pre>
                  </div>
                  <div>
                    <p className="text-gray-300 font-medium mb-1">3. Kurun (otomatik enrollment başlar)</p>
                    <pre className="bg-gray-900 rounded p-2 text-gray-400 overflow-x-auto">
{`dpkg -i /etc/dlp-agent/dlp-agent.deb
# → Sertifika alır, servisi başlatır
systemctl status dlp-agent`}
                    </pre>
                  </div>
                  <div>
                    <p className="text-gray-300 font-medium mb-1">setup.conf örneği (otomatik oluşturulur)</p>
                    <pre className="bg-gray-900 rounded p-2 text-gray-400 overflow-x-auto font-mono">
{`SERVER_IP=${merged.server_external_ip || '<sunucu-ip>'}
AGENT_PORT=${merged.server_agent_port || '8443'}
ADMIN_PORT=${merged.server_admin_port || '9443'}
ENROLLMENT_TOKEN=<otomatik-dolu>`}
                    </pre>
                  </div>
                </div>
              </div>

              {/* Token rotasyonu */}
              <div className="border border-gray-800 rounded-lg p-3 mt-2">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-gray-300">Enrollment Token Rotasyonu</p>
                    <p className="text-xs text-gray-500 mt-0.5">Eski token'ı geçersiz kılıp yeni bir token üretir. Mevcut agent'lar etkilenmez.</p>
                  </div>
                  <button onClick={regenerateToken} className="btn-ghost flex items-center gap-2 text-xs">
                    <RefreshCw className="w-3.5 h-3.5" />
                    Token Yenile
                  </button>
                </div>
                {tokenMsg && (
                  <p className="text-xs mt-2 text-blue-400">{tokenMsg}</p>
                )}
              </div>
            </>
          )}

          {section === 'general' && (
            <>
              <h2 className="text-sm font-semibold text-gray-300">Genel Ayarlar</h2>
              <SettingRow label="Heartbeat Aralığı (sn)" settingKey="agent_heartbeat_interval_sec" value={merged.agent_heartbeat_interval_sec ?? '60'} onChange={set} type="number" hint="60" />
              <SettingRow label="Oturum Zaman Aşımı (dk)" settingKey="session_timeout_min" value={merged.session_timeout_min ?? '60'} onChange={set} type="number" />
              <SettingRow label="Parola Asgari Uzunluğu" settingKey="password_min_length" value={merged.password_min_length ?? '12'} onChange={set} type="number" hint="12 (8-72); yalnızca yeni/değişen parolalar" />
              <SettingRow label="Admin için MFA Zorunlu" settingKey="mfa_required_for_admin" value={merged.mfa_required_for_admin ?? 'false'} onChange={set} type="toggle" />
              <SettingRow label="Sayfa Başı Olay" settingKey="max_events_per_page" value={merged.max_events_per_page ?? '100'} onChange={set} type="number" />
              <SettingRow label="Agent Log Buffer (MB)" settingKey="agent_log_buffer_mb" value={merged.agent_log_buffer_mb ?? '1024'} onChange={set} type="number" hint="Varsayılan 1024 MB (1 GB)" />
            </>
          )}

          {section === 'rbac' && <RoleManager />}

          {section === 'ldap' && (
            <>
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-gray-300">LDAP / Active Directory</h2>
                <button onClick={testLdap} disabled={ldapTesting} className="btn-ghost flex items-center gap-2 text-xs">
                  <TestTube className="w-3.5 h-3.5" />
                  {ldapTesting ? 'Test ediliyor...' : 'Bağlantı Test Et'}
                </button>
              </div>
              {ldapResult && (
                <div className={`text-xs p-2 rounded-lg border ${ldapResult.ok ? 'border-green-800 text-green-400 bg-green-900/20' : 'border-red-800 text-red-400 bg-red-900/20'}`}>
                  {ldapResult.msg}
                </div>
              )}
              <SettingRow label="LDAP Etkin" settingKey="ldap_enabled" value={merged.ldap_enabled ?? 'false'} onChange={set} type="toggle" />
              <SettingRow label="LDAP URL" settingKey="ldap_url" value={merged.ldap_url ?? ''} onChange={set} hint="ldaps://ad.example.com:636" />
              <SettingRow label="Bind DN" settingKey="ldap_bind_dn" value={merged.ldap_bind_dn ?? ''} onChange={set} hint="cn=dlp-service,dc=example,dc=com" />
              <SettingRow label="Bind Şifresi" settingKey="ldap_bind_password" value={merged.ldap_bind_password ?? ''} onChange={set} type="password" />
              <SettingRow label="Base DN" settingKey="ldap_base_dn" value={merged.ldap_base_dn ?? ''} onChange={set} hint="dc=example,dc=com" />
              <SettingRow label="Kullanıcı Filtresi" settingKey="ldap_user_filter" value={merged.ldap_user_filter ?? ''} onChange={set} hint="(objectClass=person)" />
              <SettingRow label="Kullanıcı Adı Alanı" settingKey="ldap_attr_username" value={merged.ldap_attr_username ?? 'sAMAccountName'} onChange={set} />
              <SettingRow label="TLS Kullan" settingKey="ldap_tls" value={merged.ldap_tls ?? 'true'} onChange={set} type="toggle" />
            </>
          )}

          {section === 'kerberos' && (
            <>
              <h2 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-amber-400" /> Kerberos / SPNEGO (SSO)
              </h2>
              <p className="text-xs text-gray-500">
                Active Directory ortamında tek oturum açma. Tarayıcı, sunucuya Kerberos bileti ile
                otomatik kimlik doğrular. Kullanıcılar ilk girişte otomatik oluşturulur (varsayılan rol: viewer).
              </p>

              {}
              <div className={`flex items-center gap-2 text-xs p-2 rounded-lg border ${
                kerbStatus?.keytab_loaded ? 'border-green-800 text-green-400 bg-green-900/20' : 'border-gray-700 text-gray-500 bg-gray-900/40'
              }`}>
                {kerbStatus?.keytab_loaded
                  ? <><CheckCircle2 className="w-3.5 h-3.5" /> Keytab yüklü {kerbStatus.source && `(${kerbStatus.source})`}</>
                  : <>Keytab henüz yüklenmedi</>}
              </div>

              <SettingRow label="Kerberos Etkin" settingKey="kerberos_enabled" value={merged.kerberos_enabled ?? 'false'} onChange={set} type="toggle" />
              <SettingRow label="Realm" settingKey="kerberos_realm" value={merged.kerberos_realm ?? ''} onChange={set} hint="SIRKET.LOCAL" />
              <SettingRow label="SPN (Service Principal)" settingKey="kerberos_spn" value={merged.kerberos_spn ?? ''} onChange={set} hint="HTTP/dlp.sirket.local@SIRKET.LOCAL" />

              {}
              <div className="space-y-1.5">
                <label className="block text-xs text-gray-400">Keytab Dosyası Yükle</label>
                <label className="btn-ghost border cursor-pointer inline-flex" style={{ borderColor: 'var(--line)' }}>
                  <Upload className="w-4 h-4" /> Keytab Seç (.keytab)
                  <input type="file" className="hidden" accept=".keytab,application/octet-stream"
                    onChange={e => { const f = e.target.files?.[0]; if (f) handleKeytabUpload(f) }} />
                </label>
                {keytabMsg && (
                  <p className={`text-xs ${keytabMsg.ok ? 'text-green-400' : 'text-red-400'}`}>{keytabMsg.text}</p>
                )}
                <p className="text-[11px] text-gray-600">
                  Keytab AD'de <span className="font-mono">ktpass</span> ile üretilir ve şifreli olarak DB'de saklanır.
                  Yükleme sonrası sıcak devreye girer (yeniden başlatma gerekmez).
                </p>
              </div>

              <div className="text-xs p-2 rounded-lg border border-blue-800/50 text-blue-300/80 bg-blue-900/15">
                Not: Kerberos SSO yalnızca AD'ye katılmış ve Negotiate için yapılandırılmış
                tarayıcılarda çalışır. Yanlış yapılandırma mevcut yerel/LDAP girişini etkilemez.
              </div>
            </>
          )}

          {section === 'notifications' && (
            <>
              {notifyMsg && (
                <div className={`text-xs p-2 rounded-lg border ${notifyMsg.ok ? 'border-green-800 text-green-400 bg-green-900/20' : 'border-red-800 text-red-400 bg-red-900/20'}`}>
                  {notifyMsg.text}
                </div>
              )}

              {/* ─── E-posta (SMTP) ─── */}
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-gray-300">E-posta (SMTP) Bildirimleri</h2>
                <button onClick={() => testNotify('email')} disabled={testingNotify === 'email'} className="btn-ghost flex items-center gap-2 text-xs">
                  <TestTube className="w-3.5 h-3.5" />
                  {testingNotify === 'email' ? 'Gönderiliyor...' : 'Test E-postası Gönder'}
                </button>
              </div>
              <SettingRow label="E-posta Bildirimi Etkin" settingKey="smtp_enabled" value={merged.smtp_enabled ?? 'false'} onChange={set} type="toggle" />
              <SettingRow label="SMTP Sunucu" settingKey="smtp_host" value={merged.smtp_host ?? ''} onChange={set} hint="smtp.example.com" />
              <div className="grid grid-cols-2 gap-3">
                <SettingRow label="SMTP Port" settingKey="smtp_port" value={merged.smtp_port ?? '587'} onChange={set} type="number" hint="465=TLS, 587=STARTTLS, 25=düz" />
                <div className="space-y-1">
                  <label className="block text-xs text-gray-400">Şifreleme</label>
                  <select value={merged.smtp_encryption ?? 'starttls'} onChange={e => set('smtp_encryption', e.target.value)} className="select w-full">
                    <option value="starttls">STARTTLS (587)</option>
                    <option value="tls">TLS / SSL (465)</option>
                    <option value="none">Şifrelemesiz (25)</option>
                  </select>
                </div>
              </div>
              <div className="space-y-1">
                <label className="block text-xs text-gray-400">Kimlik Doğrulama Modu</label>
                <select value={merged.smtp_auth_mode ?? 'plain'} onChange={e => set('smtp_auth_mode', e.target.value)} className="select w-full">
                  <option value="plain">Kullanıcı/Şifre (relay user)</option>
                  <option value="none">Kimliksiz (IP tabanlı relay)</option>
                </select>
                <p className="text-[11px] text-gray-600">
                  IP tabanlı relay: sunucunuz bu makinenin IP'sine yetki vermişse kullanıcı/şifre gerekmez.
                </p>
              </div>
              {(merged.smtp_auth_mode ?? 'plain') === 'plain' && (
                <div className="grid grid-cols-2 gap-3">
                  <SettingRow label="Kullanıcı Adı" settingKey="smtp_username" value={merged.smtp_username ?? ''} onChange={set} hint="dlp@example.com" />
                  <SettingRow label="Şifre" settingKey="smtp_password" value={merged.smtp_password ?? ''} onChange={set} type="password" />
                </div>
              )}
              <SettingRow label="Gönderen Adresi (From)" settingKey="smtp_from" value={merged.smtp_from ?? ''} onChange={set} hint="dlp-alarm@example.com" />
              <SettingRow label="Alarm Alıcıları (virgülle)" settingKey="alert_email_recipients" value={merged.alert_email_recipients ?? ''} onChange={set} hint="soc@example.com, admin@example.com" />

              <hr className="border-gray-800" />

              {}
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-gray-300">Webhook (JSON Yönlendirme)</h2>
                <button onClick={() => testNotify('webhook')} disabled={testingNotify === 'webhook'} className="btn-ghost flex items-center gap-2 text-xs">
                  <TestTube className="w-3.5 h-3.5" />
                  {testingNotify === 'webhook' ? 'Gönderiliyor...' : 'Test Webhook Gönder'}
                </button>
              </div>
              <p className="text-xs text-gray-500">Alarmlar JSON formatında ({`{alert, event}`}) belirtilen adrese POST edilir.</p>
              <SettingRow label="Webhook Etkin" settingKey="webhook_enabled" value={merged.webhook_enabled ?? 'false'} onChange={set} type="toggle" />
              <SettingRow label="Hedef URL" settingKey="webhook_url" value={merged.webhook_url ?? ''} onChange={set} hint="https://siem.example.com/ingest" />
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="block text-xs text-gray-400">HTTP Metodu</label>
                  <select value={merged.webhook_method ?? 'POST'} onChange={e => set('webhook_method', e.target.value)} className="select w-full">
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                  </select>
                </div>
              </div>
              <div className="space-y-1">
                <label className="block text-xs text-gray-400">Ek Başlıklar (her satır "Anahtar: Değer")</label>
                <textarea
                  value={merged.webhook_headers ?? ''}
                  onChange={e => set('webhook_headers', e.target.value)}
                  placeholder={'Authorization: Bearer xyz\nX-Source: linuxdlp'}
                  rows={3}
                  className="input text-xs font-mono"
                />
              </div>

              <hr className="border-gray-800" />

              {}
              <div>
                <h2 className="text-sm font-semibold text-gray-300">Alarm Mail Şablonu</h2>
                <p className="text-xs text-gray-500 mt-1">
                  Hassas veri (TCKN, kredi kartı vb.) tespit edildiğinde otomatik gönderilen e-postanın
                  konu ve gövdesini buradan düzenleyin. Boş bırakılırsa yerleşik varsayılan kullanılır.
                </p>
              </div>
              <SettingRow label="Mail Konusu" settingKey="alert_email_subject_template"
                value={merged.alert_email_subject_template ?? ''} onChange={set}
                hint="[LinuxDLP] {{severity}} alarm — {{type_label}} ({{hostname}})" />
              <div className="space-y-1">
                <label className="block text-xs text-gray-400">Mail Gövdesi</label>
                <textarea
                  value={merged.alert_email_body_template ?? ''}
                  onChange={e => set('alert_email_body_template', e.target.value)}
                  placeholder={'Boş = varsayılan şablon.\n\nKullanılabilir: {{severity}} {{type_label}} {{hostname}} {{match_types}} {{matched_value}} {{rule_description}} {{path}} {{action}} {{timestamp}} {{event_id}} {{agent_id}}'}
                  rows={8}
                  className="input text-xs font-mono"
                />
                <p className="text-[11px] text-gray-600">
                  Placeholder'lar: <span className="font-mono text-gray-500">{'{{severity}} {{type_label}} {{hostname}} {{match_types}} {{matched_value}} {{rule_description}} {{path}} {{action}} {{timestamp}}'}</span>
                </p>
              </div>

              <hr className="border-gray-800" />

              {/* ─── Syslog ─── */}
              <h2 className="text-sm font-semibold text-gray-300">Syslog (SIEM)</h2>
              <SettingRow label="Syslog Etkin" settingKey="syslog_enabled" value={merged.syslog_enabled ?? 'false'} onChange={set} type="toggle" />
              <SettingRow label="Syslog Adresi" settingKey="syslog_address" value={merged.syslog_address ?? 'localhost:514'} onChange={set} />
            </>
          )}

          {section === 'features' && (
            <>
              <h2 className="text-sm font-semibold text-gray-300">Agent Özellik Kontrolü</h2>
              <p className="text-xs text-gray-500">Bu ayarlar WebSocket üzerinden bağlı tüm agent'lara push edilir.</p>
              {[
                { key: 'feature_file_monitoring',      label: 'Dosya İzleme',        hint: 'inotify tabanlı' },
                { key: 'feature_usb_monitoring',       label: 'USB İzleme',          hint: 'udev netlink' },
                { key: 'feature_network_monitoring',   label: 'Ağ Transfer İzleme',  hint: '/proc/net okuma' },
                { key: 'feature_cups_monitoring',      label: 'Yazıcı İzleme',       hint: 'CUPS log analizi' },
                { key: 'feature_clipboard_monitoring', label: 'Clipboard İzleme',    hint: 'xclip/wl-paste' },
                { key: 'feature_ocr_enabled',          label: 'OCR Tarama',          hint: 'tesseract-ocr' },
                { key: 'feature_email_monitoring',     label: 'E-posta İzleme',      hint: 'MTA log analizi' },
                { key: 'feature_process_monitoring',   label: 'Proses İzleme',       hint: '/proc analizi' },
                { key: 'feature_command_auditing',     label: 'Terminal Komut İzleme', hint: 'netlink — hassas komutlar (adduser, scp, sudo, dd...). Toplu güncellemede kapatılabilir.' },
                { key: 'feature_screenshot_detection', label: 'Ekran Görüntüsü Tespiti', hint: '' },
                { key: 'feature_fingerprinting',       label: 'Dosya Parmak İzi',    hint: 'Hash tabanlı eşleştirme' },
              ].map(f => (
                <SettingRow key={f.key} label={f.label} settingKey={f.key}
                  value={merged[f.key] ?? 'true'} onChange={set} type="toggle" hint={f.hint} />
              ))}

              <hr className="border-gray-800" />
              <UsbControlEditor value={merged.usb_control} onChange={set} />

              <hr className="border-gray-800" />
              <h2 className="text-sm font-semibold text-gray-300">Hassas Veri Maskeleme</h2>
              <SettingRow
                label="Hassas Verileri Maskele"
                settingKey="data_masking_enabled"
                value={merged.data_masking_enabled ?? 'true'}
                onChange={set}
                type="toggle"
                hint="Açık: loglarda 123****890 gösterilir. Kapalı: gerçek değer kaydedilir (arama için tam görünürlük). Değişiklik bağlı ajanlara anında uygulanır."
              />
              {(merged.data_masking_enabled ?? 'true') === 'false' && (
                <div className="text-xs p-2 rounded-lg border border-amber-800 text-amber-400 bg-amber-900/20">
                  ⚠ Maskeleme kapalı: TCKN, kredi kartı gibi hassas veriler loglara açık (maskelenmemiş) kaydedilecek.
                  Yalnızca yetkili DLP ekibinin erişebildiğinden emin olun.
                </div>
              )}
            </>
          )}

          {section === 'retention' && (
            <>
              <h2 className="text-sm font-semibold text-gray-300">Veri Saklama Politikası</h2>
              <p className="text-xs text-gray-500 -mt-1">
                Süresi dolan kayıtlar sunucu tarafından 12 saatte bir otomatik silinir ve silme işlemi denetim günlüğüne yazılır (ISO 27001 A.5.33).
              </p>
              <SettingRow label="Olay Saklama Süresi (gün)" settingKey="event_retention_days" value={merged.event_retention_days ?? '365'} onChange={set} type="number" hint="ISO 27001: min 365 gün" />
              <SettingRow label="Alarm Saklama Süresi (gün)" settingKey="alert_retention_days" value={merged.alert_retention_days ?? '365'} onChange={set} type="number" />
              <SettingRow label="OpenSearch URL" settingKey="opensearch_url" value={merged.opensearch_url ?? ''} onChange={set} hint="http://localhost:9200" />
              <SettingRow label="OpenSearch Index" settingKey="opensearch_index" value={merged.opensearch_index ?? 'linuxdlp-events'} onChange={set} />
            </>
          )}

          {section === 'license' && (
            <>
              <h2 className="text-sm font-semibold text-gray-300">Ürün Lisansı</h2>
              <p className="text-xs text-gray-500 -mt-1">
                LinuxDLP tescilli yazılımdır; kullanım kapsamı (ajan sayısı, süre) lisans
                anahtarıyla belirlenir. Lisanssız kurulumlar demo modda çalışır.
              </p>

              {licenseInfo && (
                <div className="text-xs rounded-lg border border-gray-800 bg-gray-900/40 px-3 py-3 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-gray-400">Durum</span>
                    <span className={`font-semibold ${
                      licenseInfo.status === 'licensed' ? 'text-green-400'
                      : licenseInfo.status === 'expired' ? 'text-red-400' : 'text-yellow-400'
                    }`}>
                      {licenseInfo.status === 'licensed' ? 'Lisanslı'
                        : licenseInfo.status === 'expired' ? 'Süresi Dolmuş' : 'Demo Mod'}
                    </span>
                  </div>
                  {licenseInfo.customer && (
                    <div className="flex items-center justify-between">
                      <span className="text-gray-400">Müşteri</span>
                      <span className="text-gray-200">{licenseInfo.customer}</span>
                    </div>
                  )}
                  {licenseInfo.license_id && (
                    <div className="flex items-center justify-between">
                      <span className="text-gray-400">Lisans ID</span>
                      <span className="text-gray-300 font-mono">{licenseInfo.license_id}</span>
                    </div>
                  )}
                  {licenseInfo.expires_at && (
                    <div className="flex items-center justify-between">
                      <span className="text-gray-400">Süre sonu</span>
                      <span className="text-gray-200">{new Date(licenseInfo.expires_at).toLocaleDateString('tr-TR')}</span>
                    </div>
                  )}
                  <div className="flex items-center justify-between">
                    <span className="text-gray-400">Ajan kullanımı</span>
                    <span className={`font-mono ${licenseInfo.used_agents >= licenseInfo.max_agents ? 'text-red-400' : 'text-gray-200'}`}>
                      {licenseInfo.used_agents} / {licenseInfo.max_agents}
                    </span>
                  </div>
                  {licenseInfo.detail && (
                    <p className="text-yellow-500/80 pt-1 border-t border-gray-800">{licenseInfo.detail}</p>
                  )}
                </div>
              )}

              <div className="space-y-2">
                <label className="block text-xs text-gray-400">Lisans dosyası yükle (.lic)</label>
                <input
                  type="file"
                  accept=".lic,application/json"
                  disabled={licUploading}
                  onChange={e => { const f = e.target.files?.[0]; if (f) uploadLicense(f); e.target.value = '' }}
                  className="block text-xs text-gray-400 file:mr-3 file:px-3 file:py-1.5 file:rounded-lg file:border-0 file:bg-blue-600 file:text-white file:text-xs file:cursor-pointer hover:file:bg-blue-500"
                />
                {licMsg && (
                  <p className={`text-xs ${licMsg.ok ? 'text-green-400' : 'text-red-400'}`}>{licMsg.text}</p>
                )}
                <p className="text-xs text-gray-600">
                  Lisans edinmek veya kapsam genişletmek için satıcınızla iletişime geçin.
                </p>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
