import { useState, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Fingerprint as FpIcon, Upload, Trash2, FileText, ShieldCheck, X } from 'lucide-react'
import { fingerprintAPI, type Fingerprint } from '../api/client'
import { format } from 'date-fns'

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

function UploadDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [category, setCategory] = useState('gizli')
  const [file, setFile] = useState<File | null>(null)
  const [err, setErr] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)

  const upload = useMutation({
    mutationFn: () => fingerprintAPI.create(file!, name || file!.name, category),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['fingerprints'] })
      onClose()
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      setErr(msg || 'Yükleme başarısız')
    },
  })

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/60" />
      <div className="relative w-full max-w-md login-card p-6" onClick={e => e.stopPropagation()}
           style={{ background: 'var(--s1)' }}>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-400" /> Korunan Doküman Ekle
          </h2>
          <button onClick={onClose} className="btn-icon"><X className="w-4 h-4" /></button>
        </div>

        <p className="text-xs text-gray-500 mb-4">
          Referans dokümanı yükleyin; sunucu içeriğini parçalara ayırarak parmak izini çıkarır ve
          tüm ajanlara dağıtır. Ajanlar bu belgenin birebir <b>veya kısmi</b> kopyalarını tespit eder.
        </p>

        {err && <div className="mb-3 p-2.5 rounded-lg bg-red-500/10 border border-red-500/25 text-red-400 text-xs">{err}</div>}

        <div className="space-y-3">
          <div>
            <label className="block text-[11px] text-gray-400 mb-1.5 uppercase tracking-wider">Doküman</label>
            <button
              onClick={() => fileRef.current?.click()}
              className="w-full flex items-center gap-2 px-3 py-2.5 rounded-lg border border-dashed text-sm text-gray-400 hover:text-white transition-colors"
              style={{ borderColor: 'var(--line)', background: 'var(--s2)' }}
            >
              <Upload className="w-4 h-4" />
              {file ? file.name : 'Dosya seç (docx, pdf, xlsx, txt…)'}
            </button>
            <input ref={fileRef} type="file" className="hidden"
              accept=".docx,.xlsx,.pptx,.odt,.ods,.pdf,.rtf,.doc,.xls,.txt,.csv"
              onChange={e => { const f = e.target.files?.[0]; if (f) { setFile(f); if (!name) setName(f.name) } }} />
          </div>
          <div>
            <label className="block text-[11px] text-gray-400 mb-1.5 uppercase tracking-wider">Ad</label>
            <input className="input" value={name} onChange={e => setName(e.target.value)} placeholder="Örn. 2026 Bütçe Planı" />
          </div>
          <div>
            <label className="block text-[11px] text-gray-400 mb-1.5 uppercase tracking-wider">Kategori</label>
            <select className="select" value={category} onChange={e => setCategory(e.target.value)}>
              <option value="gizli">Gizli</option>
              <option value="cok_gizli">Çok Gizli</option>
              <option value="finansal">Finansal</option>
              <option value="kaynak_kod">Kaynak Kod</option>
              <option value="kisisel_veri">Kişisel Veri</option>
              <option value="sozlesme">Sözleşme</option>
            </select>
          </div>
        </div>

        <div className="flex gap-2 mt-5">
          <button onClick={onClose} className="btn-ghost flex-1 justify-center">İptal</button>
          <button
            onClick={() => { setErr(''); upload.mutate() }}
            disabled={!file || upload.isPending}
            className="btn-primary flex-1 justify-center"
          >
            {upload.isPending ? 'Yükleniyor…' : 'Parmak İzi Oluştur'}
          </button>
        </div>
      </div>
    </div>
  )
}

const CATEGORY_LABELS: Record<string, string> = {
  gizli: 'Gizli', cok_gizli: 'Çok Gizli', finansal: 'Finansal',
  kaynak_kod: 'Kaynak Kod', kisisel_veri: 'Kişisel Veri', sozlesme: 'Sözleşme',
}

export default function Fingerprints() {
  const qc = useQueryClient()
  const [showUpload, setShowUpload] = useState(false)
  const { data = [], isLoading } = useQuery<Fingerprint[]>({
    queryKey: ['fingerprints'],
    queryFn: () => fingerprintAPI.list().then(r => r.data),
  })
  const del = useMutation({
    mutationFn: (id: number) => fingerprintAPI.delete(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['fingerprints'] }),
  })

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white">Doküman Parmak İzleri</h1>
          <p className="text-gray-500 text-sm mt-0.5">Korunan belgelerin birebir ve kısmi kopyalarını tespit edin</p>
        </div>
        <button onClick={() => setShowUpload(true)} className="btn-primary">
          <Upload className="w-4 h-4" /> Doküman Ekle
        </button>
      </div>

      <div className="card p-0 overflow-hidden">
        {isLoading ? (
          <div className="py-10 text-center text-gray-500">Yükleniyor…</div>
        ) : data.length === 0 ? (
          <div className="py-16 text-center">
            <FpIcon className="w-10 h-10 text-gray-700 mx-auto mb-3" />
            <p className="text-gray-500 text-sm">Henüz korunan doküman yok.</p>
            <p className="text-gray-600 text-xs mt-1">Bir referans belge ekleyerek başlayın.</p>
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-xs text-gray-500">
                <th className="text-left px-4 py-3 font-medium">Doküman</th>
                <th className="text-left px-4 py-3 font-medium w-32">Kategori</th>
                <th className="text-left px-4 py-3 font-medium w-24">Parça</th>
                <th className="text-left px-4 py-3 font-medium w-24">Boyut</th>
                <th className="text-left px-4 py-3 font-medium w-32">Eklendi</th>
                <th className="w-12" />
              </tr>
            </thead>
            <tbody>
              {data.map(fp => (
                <tr key={fp.id} className="table-row border-b border-gray-800/50">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2.5">
                      <FileText className="w-4 h-4 text-blue-400 shrink-0" />
                      <div>
                        <div className="text-gray-200 font-medium">{fp.name}</div>
                        <div className="text-xs text-gray-600 font-mono">{fp.filename}</div>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <span className="chip">{CATEGORY_LABELS[fp.category] ?? fp.category ?? '—'}</span>
                  </td>
                  <td className="px-4 py-3 text-gray-400 tabular">{fp.chunk_count}</td>
                  <td className="px-4 py-3 text-gray-400 tabular">{formatBytes(fp.size_bytes)}</td>
                  <td className="px-4 py-3 text-gray-500 text-xs">{format(new Date(fp.created_at), 'dd.MM.yyyy')}</td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => { if (confirm(`"${fp.name}" parmak izini sil?`)) del.mutate(fp.id) }}
                      className="btn-icon hover:!text-red-400" title="Sil"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {showUpload && <UploadDialog onClose={() => setShowUpload(false)} />}
    </div>
  )
}
