import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  CheckCircle, Bell, Download, RefreshCw, Monitor, Mail, X,
  MessageSquarePlus, UserCog, Send,
} from 'lucide-react'
import { alertsAPI, type Alert, type AlertStatus, type DLPEvent } from '../api/client'
import { formatDistanceToNow, format } from 'date-fns'
import { tr } from 'date-fns/locale'

const STATUS_META: Record<AlertStatus, { label: string; cls: string }> = {
  open:           { label: 'Açık',            cls: 'bg-red-500/10 text-red-400 border-red-500/25' },
  investigating:  { label: 'İnceleniyor',     cls: 'bg-amber-500/10 text-amber-400 border-amber-500/25' },
  resolved:       { label: 'Çözüldü',         cls: 'bg-green-500/10 text-green-400 border-green-500/25' },
  false_positive: { label: 'Yanlış Pozitif',  cls: 'bg-gray-500/10 text-gray-400 border-gray-500/25' },
}

function StatusBadge({ status }: { status: AlertStatus }) {
  const m = STATUS_META[status] ?? STATUS_META.open
  return <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-xs font-medium border ${m.cls}`}>{m.label}</span>
}

const TYPE_LABELS: Record<string, string> = {
  clipboard_sensitive:  'Pano — Hassas Veri',
  file_transfer:        'Dosya Yazıldı',
  file_access:          'Dosya Erişimi',
  network_upload:       'Ağ Aktarımı',
  usb_connect:          'USB Bağlandı',
  usb_transfer:         'USB Aktarımı',
  email_sensitive:      'E-posta — Hassas Veri',
  email_sent:           'E-posta Gönderildi',
  email_client_active:  'E-posta İstemcisi',
  print_job:            'Yazdırma',
  print_sensitive:      'Yazdırma — Hassas Veri',
  screenshot_attempt:   'Ekran Görüntüsü',
  risky_process:        'Riskli Uygulama',
  ocr_sensitive_data:   'OCR — Hassas Veri',
  command_executed:     'Komut Çalıştırıldı',
  file_quarantined:     'Dosya Karantinaya Alındı',
  agent_audit_anomaly:  'Ajan Denetim Anomalisi',
}

const COMMAND_CATEGORY_LABELS: Record<string, string> = {
  hesap:    'Hesap Yönetimi',
  yetki:    'Yetki Yükseltme',
  sizdirma: 'Veri Sızdırma Aracı',
  sistem:   'Sistem / Kalıcılık',
}

// Komutu çalıştıran kullanıcıyı okunur biçimde döner. sudo/su altında
// çalıştırılmışsa efektif kullanıcı (örn. root) ile oturumu açan asıl
// kullanıcı (login_user) birlikte gösterilir: "root (oturum: yusuf)".
function describeCommandUser(d: Record<string, string>): string {
  if (!d.user) return ''
  if (d.login_user && d.login_user !== d.user) {
    return `${d.user} (oturum: ${d.login_user})`
  }
  return d.user
}

const MATCH_TYPE_LABELS: Record<string, string> = {
  tckn:        'TC Kimlik No',
  vkn:         'Vergi No',
  credit_card: 'Kredi Kartı',
  iban_tr:     'IBAN',
  email:       'E-posta',
  passport_tr: 'Pasaport',
  ipv4_private:'Dahili IP',
}

function humanizeMatchTypes(raw: string): string {
  return raw.split(',')
    .map(t => MATCH_TYPE_LABELS[t.trim()] ?? t)
    .join(', ')
}

function describeEvent(event: DLPEvent | undefined): { title: string; detail: string } {
  if (!event) return { title: '—', detail: '' }
  const d = event.details ?? {}
  const label = TYPE_LABELS[event.type] ?? event.type.replace(/_/g, ' ')

  const matchPart = d.matched_value
    ? `${humanizeMatchTypes(d.match_types ?? '')} tespit edildi: ${d.matched_value}`
    : ''

  switch (event.type) {
    case 'clipboard_sensitive':
      return {
        title: label,
        detail: matchPart || 'Hassas veri panoya kopyalandı',
      }
    case 'file_transfer':
    case 'file_access': {
      const fname = d.path ? d.path.split('/').pop() ?? d.path : '?'
      return {
        title: label,
        detail: [fname, matchPart].filter(Boolean).join(' — ') || d.path || '?',
      }
    }
    case 'network_upload':
      return {
        title: label,
        detail: d.remote_addr ? `Hedef: ${d.remote_addr}` : matchPart || '?',
      }
    case 'usb_connect':
    case 'usb_transfer':
      return {
        title: label,
        detail: [d.devname, d.id_model].filter(Boolean).join(' · ') || '?',
      }
    case 'email_sensitive':
      return {
        title: label,
        detail: [
          d.to   ? `Alıcı: ${d.to}`     : '',
          d.subject ? `Konu: ${d.subject}` : '',
          matchPart,
        ].filter(Boolean).join(' · ') || '?',
      }
    case 'email_sent':
      return {
        title: label,
        detail: d.to ? `Alıcı: ${d.to}` : 'Giden e-posta',
      }
    case 'print_job':
    case 'print_sensitive':
      return {
        title: label,
        detail: [d.printer, d.document ?? d.path].filter(Boolean).join(' · ') || matchPart || '?',
      }
    case 'screenshot_attempt':
      return {
        title: label,
        detail: d.app ? `Uygulama: ${d.app}` : 'Ekran görüntüsü alındı',
      }
    case 'risky_process':
      return {
        title: label,
        detail: d.app ? `Uygulama: ${d.app}` : d.comm ? `Proses: ${d.comm}` : '?',
      }
    case 'ocr_sensitive_data':
      return {
        title: label,
        detail: matchPart || 'Görüntüde hassas veri tespit edildi',
      }
    case 'command_executed': {
      const who = describeCommandUser(d)
      return {
        title: d.command ? `${label}: ${d.command}` : label,
        detail: [
          who ? `Kullanıcı: ${who}` : '',
          d.cmdline,
          COMMAND_CATEGORY_LABELS[d.category ?? ''] ?? '',
        ].filter(Boolean).join(' · ') || '?',
      }
    }
    default:
      return {
        title: label,
        detail: d.rule_description ?? matchPart ?? '',
      }
  }
}

function SeverityBadge({ s }: { s: string }) {
  if (s === 'critical') return <span className="badge-critical">Kritik</span>
  if (s === 'warning')  return <span className="badge-warning">Uyarı</span>
  return <span className="badge-info">Bilgi</span>
}

const STATUS_FLOW: AlertStatus[] = ['open', 'investigating', 'resolved', 'false_positive']

function TriageDrawer({ alert, onClose }: { alert: Alert; onClose: () => void }) {
  const qc = useQueryClient()
  // Drawer kendi güncel kopyasını tutar: mutasyon yanıtıyla anında tazelenir.
  // Aksi halde prop olarak gelen snapshot eski kalır ve durum değişimi
  // ekranda yansımaz ("çözüldü'ye bastım ama açık göründü" bug'ı).
  const [current, setCurrent] = useState<Alert>(alert)
  const [assignee, setAssignee] = useState(alert.assigned_to ?? '')
  const [resolution, setResolution] = useState(alert.resolution ?? '')
  const [newComment, setNewComment] = useState('')
  const { title, detail } = describeEvent(current.event)

  const { data: comments = [] } = useQuery({
    queryKey: ['alert-comments', current.id],
    queryFn: () => alertsAPI.listComments(current.id).then(r => r.data),
  })

  const triage = useMutation({
    mutationFn: (patch: { status?: AlertStatus; assigned_to?: string; resolution?: string }) =>
      alertsAPI.updateTriage(current.id, patch),
    onSuccess: (res) => {
      setCurrent(res.data)          // sunucudan dönen güncel alarm
      setAssignee(res.data.assigned_to ?? '')
      setResolution(res.data.resolution ?? '')
      qc.invalidateQueries({ queryKey: ['alerts'] })
    },
  })

  const addComment = useMutation({
    mutationFn: (body: string) => alertsAPI.addComment(alert.id, body),
    onSuccess: () => {
      setNewComment('')
      qc.invalidateQueries({ queryKey: ['alert-comments', alert.id] })
    },
  })

  return (
    <div className="fixed inset-0 z-50 flex justify-end" onClick={onClose}>
      <div className="absolute inset-0 bg-black/50" />
      <div
        className="relative w-full max-w-lg h-full overflow-y-auto shadow-2xl"
        style={{ background: 'var(--s1)', borderLeft: '1px solid var(--line)' }}
        onClick={e => e.stopPropagation()}
      >
        <div className="sticky top-0 flex items-center justify-between px-5 h-14 z-10"
             style={{ background: 'var(--s1)', borderBottom: '1px solid var(--line)' }}>
          <h2 className="text-sm font-semibold text-white">Alarm Triyajı</h2>
          <button onClick={onClose} className="btn-icon"><X className="w-4 h-4" /></button>
        </div>

        <div className="p-5 space-y-5">
          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <SeverityBadge s={current.severity} />
              <StatusBadge status={current.status ?? 'open'} />
            </div>
            <h3 className="text-sm font-semibold text-gray-100">{title}</h3>
            {detail && <p className="text-xs text-gray-400 mt-0.5">{detail}</p>}
            <p className="text-[11px] text-gray-600 mt-1">
              {format(new Date(current.created_at), 'dd.MM.yyyy HH:mm:ss')} ·{' '}
              {current.event?.details?.hostname ?? current.event?.agent_id?.slice(0, 8)}
              {current.event?.details?.user && ` · Kullanıcı: ${describeCommandUser(current.event.details)}`}
            </p>
            {current.resolved_by && (current.status === 'resolved' || current.status === 'false_positive') && (
              <p className="text-[11px] text-green-500/80 mt-1">
                {current.resolved_by} tarafından kapatıldı
                {current.resolved_at && ` · ${format(new Date(current.resolved_at), 'dd.MM HH:mm')}`}
              </p>
            )}
          </div>

          {/* Durum akışı */}
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-2">Durum</h4>
            <div className="grid grid-cols-2 gap-2">
              {STATUS_FLOW.map(s => {
                const active = (current.status ?? 'open') === s
                const m = STATUS_META[s]
                return (
                  <button
                    key={s}
                    onClick={() => triage.mutate({ status: s })}
                    disabled={triage.isPending}
                    className={`px-3 py-2 rounded-lg text-xs font-medium border transition-all ${
                      active ? m.cls : 'text-gray-400 border-transparent hover:border-gray-700'
                    }`}
                    style={active ? {} : { background: 'var(--s2)' }}
                  >
                    {m.label}
                  </button>
                )
              })}
            </div>
          </div>

          {/* Atama */}
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-2 flex items-center gap-1.5">
              <UserCog className="w-3.5 h-3.5" /> Atanan Analist
            </h4>
            <div className="flex gap-2">
              <input
                className="input text-sm" value={assignee}
                onChange={e => setAssignee(e.target.value)}
                placeholder="kullanıcı adı"
              />
              <button
                onClick={() => triage.mutate({ assigned_to: assignee })}
                disabled={triage.isPending || assignee === (current.assigned_to ?? '')}
                className="btn-ghost text-xs shrink-0 disabled:opacity-40"
              >Kaydet</button>
            </div>
          </div>

          {/* Çözüm notu */}
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-2">Çözüm Notu</h4>
            <textarea
              className="input text-sm min-h-[64px] resize-y" value={resolution}
              onChange={e => setResolution(e.target.value)}
              placeholder="Bu alarmın nasıl ele alındığını açıklayın…"
            />
            <button
              onClick={() => triage.mutate({ resolution })}
              disabled={triage.isPending || resolution === (current.resolution ?? '')}
              className="btn-ghost text-xs mt-2 disabled:opacity-40"
            >Notu Kaydet</button>
          </div>

          {/* Yorumlar */}
          <div>
            <h4 className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-2 flex items-center gap-1.5">
              <MessageSquarePlus className="w-3.5 h-3.5" /> Triyaj Notları ({comments.length})
            </h4>
            <div className="space-y-2 mb-3">
              {comments.length === 0 && <p className="text-xs text-gray-600 italic">Henüz not yok.</p>}
              {comments.map(c => (
                <div key={c.id} className="panel p-2.5">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-medium text-gray-300">{c.author}</span>
                    <span className="text-[10px] text-gray-600">
                      {formatDistanceToNow(new Date(c.created_at), { addSuffix: true, locale: tr })}
                    </span>
                  </div>
                  <p className="text-xs text-gray-400 whitespace-pre-wrap">{c.body}</p>
                </div>
              ))}
            </div>
            <div className="flex gap-2">
              <input
                className="input text-sm" value={newComment}
                onChange={e => setNewComment(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter' && newComment.trim()) addComment.mutate(newComment.trim()) }}
                placeholder="Not ekle…"
              />
              <button
                onClick={() => newComment.trim() && addComment.mutate(newComment.trim())}
                disabled={addComment.isPending || !newComment.trim()}
                className="btn-primary text-xs shrink-0 disabled:opacity-40"
              ><Send className="w-3.5 h-3.5" /></button>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

export default function Alerts() {
  const qc = useQueryClient()
  const [filter, setFilter] = useState<'all' | 'open' | 'investigating' | 'resolved'>('open')
  const [confirmId, setConfirmId] = useState<string | null>(null)
  const [toast, setToast] = useState<{ ok: boolean; text: string } | null>(null)
  const [emailModal, setEmailModal] = useState<Alert | null>(null)
  const [emailRecipients, setEmailRecipients] = useState('')
  const [triageAlert, setTriageAlert] = useState<Alert | null>(null)

  const flash = (ok: boolean, text: string) => { setToast({ ok, text }); setTimeout(() => setToast(null), 4000) }

  const params: Record<string, string> = {}
  if (filter === 'open')          params.status = 'open'
  if (filter === 'investigating') params.status = 'investigating'
  if (filter === 'resolved')      params.status = 'resolved'

  const { data = [], isLoading, refetch } = useQuery<Alert[]>({
    queryKey: ['alerts', filter],
    queryFn: () => alertsAPI.list(params).then(r => r.data),
    refetchInterval: 10_000,
  })

  const ack = useMutation({
    mutationFn: (id: string) => alertsAPI.acknowledge(id),
    onSuccess: () => {
      setConfirmId(null)
      qc.invalidateQueries({ queryKey: ['alerts'] })
    },
  })

  const email = useMutation({
    mutationFn: ({ id, recipients }: { id: string; recipients?: string[] }) => alertsAPI.sendEmail(id, recipients),
    onSuccess: () => { setEmailModal(null); setEmailRecipients(''); flash(true, 'Alarm e-posta ile gönderildi') },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      flash(false, msg ?? 'E-posta gönderilemedi (SMTP ayarlarını kontrol edin)')
    },
  })

  function sendEmail() {
    if (!emailModal) return
    const recipients = emailRecipients.split(',').map(s => s.trim()).filter(Boolean)
    email.mutate({ id: emailModal.id, recipients: recipients.length ? recipients : undefined })
  }

  function handleAck(alertId: string) {
    ack.mutate(alertId)
  }

  function exportCSV() {
    const from = new Date(Date.now() - 30 * 86400000).toISOString()
    const to   = new Date().toISOString()
    alertsAPI.exportCSV(from, to).then(r => {
      const url = URL.createObjectURL(r.data)
      const a = document.createElement('a'); a.href = url; a.download = 'alerts.csv'; a.click()
    })
  }

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <h1 className="text-xl font-bold text-white">Alarmlar</h1>
          {filter === 'open' && data.length > 0 && (
            <span className="bg-red-600 text-white text-xs font-bold px-2 py-0.5 rounded-full">
              {data.length}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetch()} className="btn-ghost"><RefreshCw className="w-4 h-4" /></button>
          <button onClick={exportCSV} className="btn-ghost flex items-center gap-2">
            <Download className="w-4 h-4" /> CSV
          </button>
        </div>
      </div>

      {toast && (
        <div className={`card border-l-4 ${toast.ok ? 'border-l-green-500' : 'border-l-red-500'}`}>
          <p className="text-sm text-gray-200">{toast.text}</p>
        </div>
      )}

      {}
      <div className="flex gap-1 p-1 bg-gray-900 border border-gray-800 rounded-lg w-fit">
        {(['open', 'investigating', 'resolved', 'all'] as const).map(f => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              filter === f ? 'bg-blue-600 text-white' : 'text-gray-400 hover:text-white'
            }`}
          >
            {f === 'open' ? 'Açık' : f === 'investigating' ? 'İnceleniyor' : f === 'resolved' ? 'Çözüldü' : 'Tümü'}
          </button>
        ))}
      </div>

      {}
      <div className="card p-0 overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-gray-800 text-xs text-gray-500">
              <th className="text-left px-4 py-3 font-medium w-32">Zaman</th>
              <th className="text-left px-4 py-3 font-medium w-20">Ciddiyet</th>
              <th className="text-left px-4 py-3 font-medium w-36">İstemci</th>
              <th className="text-left px-4 py-3 font-medium">Olay</th>
              <th className="text-left px-4 py-3 font-medium w-32">Durum</th>
            </tr>
          </thead>
          <tbody>
            {isLoading && (
              <tr><td colSpan={5} className="text-center py-8 text-gray-500">Yükleniyor...</td></tr>
            )}
            {!isLoading && data.length === 0 && (
              <tr>
                <td colSpan={5} className="text-center py-12">
                  <Bell className="w-8 h-8 text-gray-700 mx-auto mb-2" />
                  <p className="text-gray-600 text-sm">Alarm bulunamadı</p>
                </td>
              </tr>
            )}
            {data.map(alert => {
              const { title, detail } = describeEvent(alert.event)
              const hostname = alert.event?.details?.hostname
              const actionTaken = alert.event?.details?.action_taken

              return (
                <tr key={alert.id} className="table-row border-b border-gray-800/50 cursor-pointer"
                    onClick={() => setTriageAlert(alert)}>
                  {}
                  <td className="px-4 py-3">
                    <div className="text-xs text-gray-300 font-mono">
                      {format(new Date(alert.created_at), 'dd.MM HH:mm:ss')}
                    </div>
                    <div className="text-xs text-gray-600 mt-0.5">
                      {formatDistanceToNow(new Date(alert.created_at), { addSuffix: true, locale: tr })}
                    </div>
                  </td>

                  {}
                  <td className="px-4 py-3">
                    <SeverityBadge s={alert.severity} />
                  </td>

                  {}
                  <td className="px-4 py-3">
                    {hostname ? (
                      <div className="flex items-center gap-1.5">
                        <Monitor className="w-3 h-3 text-gray-500 shrink-0" />
                        <span className="text-xs font-medium text-gray-200">{hostname}</span>
                      </div>
                    ) : (
                      <span className="text-xs text-gray-600 font-mono">
                        {alert.event?.agent_id?.slice(0, 8) ?? '—'}…
                      </span>
                    )}
                    {alert.event?.details?.user && (
                      <div className="text-[11px] text-gray-500 mt-0.5 truncate"
                           title={describeCommandUser(alert.event.details)}>
                        {describeCommandUser(alert.event.details)}
                      </div>
                    )}
                    {actionTaken && (
                      <span className={`mt-1 inline-block text-xs px-1.5 py-0.5 rounded border ${
                        actionTaken === 'block'  ? 'bg-red-900/30 text-red-400 border-red-800' :
                        actionTaken === 'alert'  ? 'bg-yellow-900/30 text-yellow-400 border-yellow-800' :
                        actionTaken === 'notify' ? 'bg-blue-900/30 text-blue-400 border-blue-800' :
                        'bg-gray-800 text-gray-500 border-gray-700'
                      }`}>
                        {actionTaken}
                      </span>
                    )}
                  </td>

                  {}
                  <td className="px-4 py-3">
                    <div className="text-xs font-medium text-gray-100">{title}</div>
                    {detail && (
                      <div className="text-xs text-gray-400 mt-0.5 max-w-md truncate" title={detail}>
                        {detail}
                      </div>
                    )}
                    {alert.event?.details?.rule_description && (
                      <div className="text-xs text-blue-500/70 mt-0.5 truncate max-w-md"
                           title={alert.event.details.rule_description}>
                        Kural: {alert.event.details.rule_description}
                      </div>
                    )}
                  </td>

                  {}
                  <td className="px-4 py-3" onClick={e => e.stopPropagation()}>
                    <div className="space-y-1.5">
                      <StatusBadge status={alert.status ?? 'open'} />
                      {alert.assigned_to && (
                        <div className="text-[11px] text-gray-500">→ {alert.assigned_to}</div>
                      )}
                      {(alert.status ?? 'open') === 'open' && (
                        confirmId === alert.id ? (
                          <div className="flex gap-1.5">
                            <button
                              onClick={() => handleAck(alert.id)}
                              disabled={ack.isPending}
                              className="text-xs px-2 py-0.5 rounded bg-green-700 hover:bg-green-600 text-white disabled:opacity-50"
                            >Evet</button>
                            <button
                              onClick={() => setConfirmId(null)}
                              className="text-xs px-2 py-0.5 rounded bg-gray-700 hover:bg-gray-600 text-gray-300"
                            >İptal</button>
                          </div>
                        ) : (
                          <button
                            onClick={() => setConfirmId(alert.id)}
                            className="flex items-center gap-1 text-xs text-green-400 hover:text-green-300 transition-colors"
                            title="Alarmı incelemeye al"
                          >
                            <CheckCircle className="w-3.5 h-3.5" /> Onayla
                          </button>
                        )
                      )}
                      <button
                        onClick={() => { setEmailModal(alert); setEmailRecipients('') }}
                        className="flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 transition-colors"
                      >
                        <Mail className="w-3.5 h-3.5" /> E-posta
                      </button>
                    </div>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      {triageAlert && <TriageDrawer alert={triageAlert} onClose={() => setTriageAlert(null)} />}

      {}
      {emailModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4">
          <div className="card max-w-md w-full space-y-4">
            <div>
              <h2 className="text-lg font-semibold text-white flex items-center gap-2">
                <Mail className="w-5 h-5 text-blue-400" /> Alarmı E-posta ile Gönder
              </h2>
              <p className="text-xs text-gray-500 mt-1">
                {describeEvent(emailModal.event).title} · {emailModal.severity}
              </p>
            </div>
            <div>
              <label className="block text-xs text-gray-400 mb-1">Alıcılar (virgülle ayırın)</label>
              <input
                type="text"
                value={emailRecipients}
                onChange={e => setEmailRecipients(e.target.value)}
                placeholder="Boş bırakılırsa ayarlardaki varsayılan alıcılara gönderilir"
                className="input text-sm"
              />
              <p className="text-[11px] text-gray-600 mt-1">
                Örn: soc@sirket.com, yonetici@sirket.com
              </p>
            </div>
            <div className="flex justify-end gap-2">
              <button onClick={() => setEmailModal(null)} className="btn-ghost">İptal</button>
              <button onClick={sendEmail} disabled={email.isPending} className="btn-primary flex items-center gap-2 disabled:opacity-50">
                <Mail className="w-4 h-4" />
                {email.isPending ? 'Gönderiliyor...' : 'Gönder'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
