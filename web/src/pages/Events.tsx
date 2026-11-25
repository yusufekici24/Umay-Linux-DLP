import { useState, useRef, useEffect, useCallback } from 'react'
import { useQuery, keepPreviousData, useQueryClient } from '@tanstack/react-query'
import {
  Search, Download, Filter, RefreshCw, ChevronDown, ChevronRight,
  ChevronLeft, X, Copy, Check, Monitor, Clock, Radio,
} from 'lucide-react'
import { eventsAPI, type DLPEvent } from '../api/client'
import { format } from 'date-fns'
import { useEventStream } from '../hooks/useEventStream'

const EVENT_TYPES = [
  'file_access', 'file_transfer', 'usb_connect', 'usb_transfer',
  'network_upload', 'clipboard_sensitive', 'ocr_sensitive_data',
  'email_sensitive', 'email_sent', 'email_client_active',
  'print_job', 'print_sensitive', 'screenshot_attempt', 'risky_process',
  'command_executed', 'file_quarantined', 'agent_audit_anomaly',
]

const PRIORITY_KEYS = ['command', 'cmdline', 'user', 'login_user', 'path', 'remote_addr', 'matched_value', 'match_types', 'app', 'rule_description', 'devname', 'id_vendor', 'id_model', 'from', 'to', 'subject']

const HIDDEN_KEYS = new Set(['hostname', 'rule_id', 'rule_tags'])

function SeverityBadge({ s }: { s: string }) {
  if (s === 'critical') return <span className="badge-critical">{s}</span>
  if (s === 'warning')  return <span className="badge-warning">{s}</span>
  return <span className="badge-info">{s}</span>
}

function TypeBadge({ type }: { type: string }) {
  const label = type.replace(/_/g, ' ')
  const colors: Record<string, string> = {
    clipboard_sensitive: 'bg-orange-900/40 text-orange-400 border-orange-800',
    ocr_sensitive_data:  'bg-purple-900/40 text-purple-400 border-purple-800',
    email_sensitive:     'bg-pink-900/40 text-pink-400 border-pink-800',
    email_sent:          'bg-pink-900/30 text-pink-300 border-pink-900',
    network_upload:      'bg-cyan-900/40 text-cyan-400 border-cyan-800',
    usb_connect:         'bg-yellow-900/40 text-yellow-400 border-yellow-800',
    screenshot_attempt:  'bg-red-900/40 text-red-400 border-red-800',
    risky_process:       'bg-red-900/30 text-red-300 border-red-900',
    print_job:           'bg-indigo-900/40 text-indigo-400 border-indigo-800',
    print_sensitive:     'bg-indigo-900/60 text-indigo-300 border-indigo-700',
    command_executed:    'bg-teal-900/40 text-teal-300 border-teal-800',
    file_quarantined:    'bg-amber-900/40 text-amber-300 border-amber-800',
    agent_audit_anomaly: 'bg-red-900/60 text-red-300 border-red-700',
  }
  const cls = colors[type] ?? 'bg-gray-800 text-gray-400 border-gray-700'
  return (
    <span className={`inline-flex px-2 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      {label}
    </span>
  )
}

function DetailRow({ details }: { details: Record<string, string> }) {
  const [expanded, setExpanded] = useState(false)

  const visible = PRIORITY_KEYS.filter(k => details[k] && !HIDDEN_KEYS.has(k))
  const rest = Object.keys(details).filter(k => !PRIORITY_KEYS.includes(k) && !HIDDEN_KEYS.has(k))
  const allKeys = [...visible, ...rest]

  if (allKeys.length === 0) {
    return <span className="text-xs text-gray-600 italic">detay yok</span>
  }

  const shownKeys = expanded ? allKeys : allKeys.slice(0, 4)

  return (
    <div className="flex flex-wrap gap-x-3 gap-y-0.5 items-start">
      {shownKeys.map(k => (
        <span key={k} className="text-xs">
          <span className="text-gray-500">{k.replace(/_/g, ' ')}:</span>{' '}
          <span className={`${
            k === 'matched_value' ? 'text-yellow-400 font-mono' :
            k === 'match_types'  ? 'text-orange-400' :
            k === 'path'         ? 'text-blue-300 font-mono' :
            k === 'command' || k === 'cmdline' ? 'text-teal-300 font-mono' :
            k === 'user' || k === 'login_user' ? 'text-amber-300' :
            k === 'action_taken' ? 'text-red-400' :
            'text-gray-200'
          }`}>
            {String(details[k]).slice(0, 120)}
          </span>
        </span>
      ))}
      {allKeys.length > 4 && (
        <button
          onClick={e => { e.stopPropagation(); setExpanded(!expanded) }}
          className="text-xs text-blue-500 hover:text-blue-400 flex items-center gap-0.5"
        >
          {expanded
            ? <><ChevronDown className="w-3 h-3" /> gizle</>
            : <><ChevronRight className="w-3 h-3" /> +{allKeys.length - 4} daha</>}
        </button>
      )}
    </div>
  )
}

function EventDrawer({ event, onClose }: { event: DLPEvent; onClose: () => void }) {
  const [copied, setCopied] = useState(false)
  const details = event.details ?? {}
  const keys = Object.keys(details)

  function copyJSON() {
    navigator.clipboard.writeText(JSON.stringify(event, null, 2)).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    })
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end" onClick={onClose}>
      <div className="absolute inset-0 bg-black/50" />
      <div
        className="relative w-full max-w-lg h-full overflow-y-auto shadow-2xl"
        style={{ background: 'var(--s1)', borderLeft: '1px solid var(--line)' }}
        onClick={e => e.stopPropagation()}
      >
        <div className="sticky top-0 flex items-center justify-between px-5 h-14"
             style={{ background: 'var(--s1)', borderBottom: '1px solid var(--line)' }}>
          <h2 className="text-sm font-semibold text-white">Olay Detayı</h2>
          <div className="flex items-center gap-1">
            <button onClick={copyJSON} className="btn-ghost text-xs py-1.5 px-2.5" title="JSON kopyala">
              {copied ? <Check className="w-3.5 h-3.5 text-green-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Kopyalandı' : 'JSON'}
            </button>
            <button onClick={onClose} className="btn-icon"><X className="w-4 h-4" /></button>
          </div>
        </div>

        <div className="p-5 space-y-5">
          <div className="flex flex-wrap items-center gap-2">
            <TypeBadge type={event.type} />
            <SeverityBadge s={event.severity} />
            {details.action_taken && (
              <span className="chip">{details.action_taken}</span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="panel p-3">
              <div className="flex items-center gap-1.5 text-gray-500 mb-1"><Clock className="w-3 h-3" /> Zaman</div>
              <div className="text-gray-200 font-mono">{format(new Date(event.timestamp), 'dd.MM.yyyy HH:mm:ss')}</div>
            </div>
            <div className="panel p-3">
              <div className="flex items-center gap-1.5 text-gray-500 mb-1"><Monitor className="w-3 h-3" /> Ajan</div>
              <div className="text-gray-200 truncate">{details.hostname ?? event.agent_id}</div>
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-2">Detaylar</h3>
            {keys.length === 0 && <p className="text-xs text-gray-600 italic">detay yok</p>}
            <div className="panel divide-y" style={{ borderColor: 'var(--line)' }}>
              {keys.map(k => (
                <div key={k} className="px-3 py-2 grid grid-cols-[9rem_1fr] gap-2"
                     style={{ borderColor: 'var(--line-soft)' }}>
                  <span className="text-xs text-gray-500 break-words">{k.replace(/_/g, ' ')}</span>
                  <span className={`text-xs break-all ${
                    k === 'matched_value' ? 'text-yellow-400 font-mono' :
                    k === 'path' || k === 'command' || k === 'cmdline' ? 'text-blue-300 font-mono' :
                    k === 'user' || k === 'login_user' ? 'text-amber-300' :
                    'text-gray-200'
                  }`}>{String(details[k])}</span>
                </div>
              ))}
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-2">Kimlik</h3>
            <div className="panel p-3 space-y-1.5 text-xs font-mono">
              <div><span className="text-gray-500">event_id:</span> <span className="text-gray-300">{event.id}</span></div>
              <div><span className="text-gray-500">agent_id:</span> <span className="text-gray-300">{event.agent_id}</span></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

const PAGE_SIZES = [50, 100, 200]

export default function Events() {
  const [severity, setSeverity] = useState('')
  const [type, setType] = useState('')
  const [search, setSearch] = useState('')
  const [pageSize, setPageSize] = useState(50)
  const [offset, setOffset] = useState(0)
  const [selected, setSelected] = useState<DLPEvent | null>(null)

  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [live, setLive] = useState(true)
  const [liveCount, setLiveCount] = useState(0)
  const qc = useQueryClient()

  const offsetRef = useRef(0)
  useEffect(() => { offsetRef.current = offset })

  // Canlı akış: yeni olay geldikçe ilk sayfadaysak listeyi tazele, aksi halde
  // yalnızca sayacı artır (kullanıcı gezinirken sayfa altından kaymasın).
  const onLiveEvent = useCallback(() => {
    setLiveCount((c) => c + 1)
    if (offsetRef.current === 0) qc.invalidateQueries({ queryKey: ['events'] })
  }, [qc])
  const { connected } = useEventStream(onLiveEvent, live)

  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  function onSearchChange(v: string) {
    setSearch(v)
    setOffset(0)
    if (timerRef.current) clearTimeout(timerRef.current)
    timerRef.current = setTimeout(() => setDebouncedSearch(v), 400)
  }

  const params: Record<string, string> = {
    limit: String(pageSize),
    offset: String(offset),
  }
  if (severity)        params.severity = severity
  if (type)            params.type     = type
  if (debouncedSearch) params.search   = debouncedSearch

  const { data, isLoading, refetch, isFetching } = useQuery({
    queryKey: ['events', severity, type, debouncedSearch, pageSize, offset],
    queryFn: () => eventsAPI.listPaged(params),
    refetchInterval: 15_000,
    placeholderData: keepPreviousData,
  })

  const events = data?.items ?? []
  const total = data?.total ?? 0
  const pageStart = total === 0 ? 0 : offset + 1
  const pageEnd = Math.min(offset + events.length, offset + pageSize)
  const hasPrev = offset > 0
  const hasNext = offset + pageSize < total

  function exportCSV() {
    const from = new Date(Date.now() - 7 * 86400000).toISOString()
    const to = new Date().toISOString()
    eventsAPI.exportCSV(from, to).then(r => {
      const url = URL.createObjectURL(r.data)
      const a = document.createElement('a'); a.href = url; a.download = 'events.csv'; a.click()
    })
  }

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <h1 className="text-xl font-bold text-white">DLP Olayları</h1>
          <button
            onClick={() => { setLive(l => !l); setLiveCount(0) }}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium border transition-colors ${
              live && connected
                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                : live
                ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                : 'bg-gray-800 text-gray-500 border-gray-700'
            }`}
            title={live ? 'Canlı akış açık — kapatmak için tıklayın' : 'Canlı akış kapalı'}
          >
            <Radio className={`w-3.5 h-3.5 ${live && connected ? 'animate-pulse' : ''}`} />
            {live ? (connected ? 'Canlı' : 'Bağlanıyor…') : 'Canlı Kapalı'}
            {live && liveCount > 0 && offset === 0 && (
              <span className="ml-0.5 tabular">+{liveCount}</span>
            )}
          </button>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => refetch()} className="btn-ghost flex items-center gap-2">
            <RefreshCw className={`w-4 h-4 ${isFetching ? 'animate-spin' : ''}`} />
          </button>
          <button onClick={exportCSV} className="btn-ghost flex items-center gap-2">
            <Download className="w-4 h-4" /> CSV İndir
          </button>
        </div>
      </div>

      {}
      <div className="card flex flex-wrap gap-3 items-center">
        <Filter className="w-4 h-4 text-gray-500" />
        <div className="relative">
          <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            type="text"
            placeholder="Hostname veya detay ara..."
            value={search}
            onChange={e => onSearchChange(e.target.value)}
            className="input pl-8 w-56 py-1.5 text-xs"
          />
        </div>
        <select value={severity} onChange={e => { setSeverity(e.target.value); setOffset(0) }} className="select w-36 py-1.5 text-xs">
          <option value="">Tüm Ciddiyetler</option>
          <option value="critical">Kritik</option>
          <option value="warning">Uyarı</option>
          <option value="info">Bilgi</option>
        </select>
        <select value={type} onChange={e => { setType(e.target.value); setOffset(0) }} className="select w-48 py-1.5 text-xs">
          <option value="">Tüm Tipler</option>
          {EVENT_TYPES.map(t => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
        </select>
        <span className="ml-auto text-xs text-gray-500 tabular">{total.toLocaleString('tr-TR')} kayıt</span>
      </div>

      {}
      <div className="card p-0 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-xs text-gray-500">
                <th className="text-left px-4 py-3 font-medium w-32">Zaman</th>
                <th className="text-left px-4 py-3 font-medium w-40">Tip</th>
                <th className="text-left px-4 py-3 font-medium w-20">Ciddiyet</th>
                <th className="text-left px-4 py-3 font-medium w-36">Ajan</th>
                <th className="text-left px-4 py-3 font-medium">Detaylar</th>
              </tr>
            </thead>
            <tbody>
              {isLoading && (
                <tr><td colSpan={5} className="text-center py-8 text-gray-500">Yükleniyor...</td></tr>
              )}
              {!isLoading && events.length === 0 && (
                <tr><td colSpan={5} className="text-center py-8 text-gray-600">Olay bulunamadı</td></tr>
              )}
              {events.map((e) => (
                <tr key={e.id} className="table-row border-b border-gray-800/50 cursor-pointer" onClick={() => setSelected(e)}>
                  <td className="px-4 py-2.5 text-xs text-gray-400 font-mono whitespace-nowrap">
                    {format(new Date(e.timestamp), 'dd.MM HH:mm:ss')}
                  </td>
                  <td className="px-4 py-2.5">
                    <TypeBadge type={e.type} />
                  </td>
                  <td className="px-4 py-2.5">
                    <SeverityBadge s={e.severity} />
                  </td>
                  <td className="px-4 py-2.5">
                    {e.details?.hostname
                      ? <span className="text-xs font-medium text-gray-200">{e.details.hostname}</span>
                      : <span className="text-xs text-gray-500 font-mono">{e.agent_id.slice(0, 8)}…</span>
                    }
                    {e.details?.action_taken && (
                      <span className={`ml-1.5 text-xs px-1 py-0.5 rounded border ${
                        e.details.action_taken === 'block'   ? 'bg-red-900/30 text-red-400 border-red-800' :
                        e.details.action_taken === 'alert'   ? 'bg-yellow-900/30 text-yellow-400 border-yellow-800' :
                        e.details.action_taken === 'notify'  ? 'bg-blue-900/30 text-blue-400 border-blue-800' :
                        'bg-gray-800 text-gray-500 border-gray-700'
                      }`}>
                        {e.details.action_taken}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5">
                    <DetailRow details={e.details ?? {}} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {}
        <div className="flex items-center justify-between px-4 py-2.5" style={{ borderTop: '1px solid var(--line)' }}>
          <div className="flex items-center gap-2 text-xs text-gray-500">
            <span>Sayfa boyutu</span>
            <select
              value={pageSize}
              onChange={e => { setPageSize(Number(e.target.value)); setOffset(0) }}
              className="select w-20 py-1 text-xs"
            >
              {PAGE_SIZES.map(s => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs text-gray-500 tabular">
              {pageStart.toLocaleString('tr-TR')}–{pageEnd.toLocaleString('tr-TR')} / {total.toLocaleString('tr-TR')}
            </span>
            <div className="flex items-center gap-1">
              <button
                onClick={() => setOffset(Math.max(0, offset - pageSize))}
                disabled={!hasPrev}
                className="btn-ghost py-1 px-2 text-xs disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <ChevronLeft className="w-3.5 h-3.5" /> Önceki
              </button>
              <button
                onClick={() => setOffset(offset + pageSize)}
                disabled={!hasNext}
                className="btn-ghost py-1 px-2 text-xs disabled:opacity-40 disabled:cursor-not-allowed"
              >
                Sonraki <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {selected && <EventDrawer event={selected} onClose={() => setSelected(null)} />}
    </div>
  )
}
