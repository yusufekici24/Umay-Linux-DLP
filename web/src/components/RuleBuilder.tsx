import { useState } from 'react'
import {
  Plus, Trash2, FileText, Usb, Upload, Clipboard, Printer, Mail, Camera, AppWindow,
  Hash, Type, FileCode2, Sparkles, Regex, X, ChevronDown, ChevronRight, AlertCircle,
} from 'lucide-react'
import type { PolicyRule } from '../api/client'
import {
  PRESETS, type ConditionBlock, type BlockType,
  blocksToPattern, blockToRegex, newBlock,
} from '../lib/policyBlocks'

const EVENT_TYPES: { key: string; label: string; icon: typeof FileText; hint: string }[] = [
  { key: 'file_transfer',       label: 'Dosya Yazma',     icon: FileText,  hint: 'Dosya kaydedilince/kopyalanınca içeriği tarar' },
  { key: 'usb_transfer',        label: 'USB Aktarımı',    icon: Usb,       hint: 'USB/harici diske kopyalanan dosyalar' },
  { key: 'network_upload',      label: 'Ağ Yükleme',      icon: Upload,    hint: 'Dış ağa gönderilen veriler' },
  { key: 'clipboard_sensitive', label: 'Pano (Kopyala)',  icon: Clipboard, hint: 'Panoya kopyalanan metin' },
  { key: 'print_sensitive',     label: 'Yazdırma',        icon: Printer,   hint: 'Yazdırılan belgeler' },
  { key: 'email_sensitive',     label: 'E-posta',         icon: Mail,      hint: 'Giden e-posta içeriği' },
  { key: 'screenshot_attempt',  label: 'Ekran Görüntüsü', icon: Camera,    hint: 'Ekran görüntüsü alma' },
  { key: 'risky_process',       label: 'Riskli Uygulama', icon: AppWindow, hint: 'Çalıştırılan riskli süreçler' },
]

const ACTIONS: { key: PolicyRule['action']; label: string; desc: string; cls: string }[] = [
  { key: 'log',    label: 'Kaydet',  desc: 'Sessizce kayıt tut',          cls: 'data-[on=true]:border-gray-400 data-[on=true]:bg-gray-500/15 data-[on=true]:text-gray-200' },
  { key: 'notify', label: 'Bildir',  desc: 'Kullanıcıya uyarı göster',    cls: 'data-[on=true]:border-blue-500 data-[on=true]:bg-blue-500/15 data-[on=true]:text-blue-300' },
  { key: 'alert',  label: 'Alarm',   desc: 'Yöneticiye alarm üret',       cls: 'data-[on=true]:border-amber-500 data-[on=true]:bg-amber-500/15 data-[on=true]:text-amber-300' },
  { key: 'block',  label: 'Karantina', desc: 'Dosyada: yazıldıktan sonra karantina; diğer kanallarda yalnızca kayıt/alarm', cls: 'data-[on=true]:border-red-500 data-[on=true]:bg-red-500/15 data-[on=true]:text-red-300' },
]

const BLOCK_MENU: { type: BlockType; label: string; icon: typeof Hash; desc: string }[] = [
  { type: 'preset',     label: 'Hazır Desen',  icon: Sparkles,  desc: 'TCKN, IBAN, VKN, kredi kartı…' },
  { type: 'keywords',   label: 'Kelime/İfade', icon: Type,      desc: 'Belirli kelimeler geçerse' },
  { type: 'digits',     label: 'Sayı Dizisi',  icon: Hash,      desc: 'N haneli sayı geçerse' },
  { type: 'extensions', label: 'Dosya Türü',   icon: FileCode2, desc: 'Belirli uzantılar (.sql, .zip)' },
  { type: 'regex',      label: 'Özel Desen',   icon: Regex,     desc: 'İleri düzey (regex)' },
]

function ChipInput({ values, onChange, placeholder }: {
  values: string[]; onChange: (v: string[]) => void; placeholder: string
}) {
  const [draft, setDraft] = useState('')
  function commit() {
    const parts = draft.split(',').map(s => s.trim()).filter(Boolean)
    if (parts.length) onChange([...values, ...parts])
    setDraft('')
  }
  return (
    <div className="flex flex-wrap gap-1.5 items-center rounded-lg px-2 py-1.5" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
      {values.map((v, i) => (
        <span key={i} className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded-md bg-blue-500/15 text-blue-300 border border-blue-500/25">
          {v}
          <button onClick={() => onChange(values.filter((_, j) => j !== i))} className="hover:text-white"><X className="w-3 h-3" /></button>
        </span>
      ))}
      <input
        value={draft}
        onChange={e => setDraft(e.target.value)}
        onKeyDown={e => { if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); commit() } }}
        onBlur={commit}
        placeholder={values.length === 0 ? placeholder : 'ekle…'}
        className="flex-1 min-w-[100px] bg-transparent text-xs text-gray-100 placeholder-gray-600 outline-none py-0.5"
      />
    </div>
  )
}

function BlockCard({ block, onChange, onDelete }: {
  block: ConditionBlock; onChange: (b: ConditionBlock) => void; onDelete: () => void
}) {
  const meta = BLOCK_MENU.find(m => m.type === block.type)!
  return (
    <div className="rounded-lg p-3 relative" style={{ background: 'var(--s2)', border: '1px solid var(--line)', borderLeft: '3px solid #3b82f6' }}>
      <div className="flex items-center justify-between mb-2">
        <span className="flex items-center gap-1.5 text-xs font-medium text-gray-300">
          <meta.icon className="w-3.5 h-3.5 text-blue-400" /> {meta.label}
        </span>
        <button onClick={onDelete} className="text-gray-600 hover:text-red-400"><Trash2 className="w-3.5 h-3.5" /></button>
      </div>

      {block.type === 'preset' && (
        <div>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
            {PRESETS.map(p => (
              <button
                key={p.key}
                onClick={() => onChange({ ...block, preset: p.key })}
                className={`text-left px-2.5 py-2 rounded-lg border text-xs transition-all ${
                  block.preset === p.key ? 'border-blue-500/50 bg-blue-500/10 text-blue-200' : 'border-gray-700 text-gray-400 hover:border-gray-600'
                }`}
              >
                <div className="font-medium">{p.label}</div>
                <div className="text-[10px] text-gray-500 mt-0.5">{p.desc}</div>
              </button>
            ))}
          </div>
          {block.preset && (
            <p className="text-[11px] text-gray-600 mt-2">Örnek eşleşme: <span className="font-mono text-gray-500">{PRESETS.find(p => p.key === block.preset)?.sample}</span></p>
          )}
        </div>
      )}

      {block.type === 'keywords' && (
        <div>
          <ChipInput values={block.keywords ?? []} onChange={v => onChange({ ...block, keywords: v })} placeholder="gizli, mahrem, confidential — Enter ile ekleyin" />
          <p className="text-[11px] text-gray-600 mt-1.5">Bu kelimelerden <b>herhangi biri</b> geçerse eşleşir (büyük/küçük harf duyarsız).</p>
        </div>
      )}

      {block.type === 'digits' && (
        <div className="flex items-center gap-2">
          <span className="text-xs text-gray-400">En az</span>
          <input type="number" min={1} max={32} value={block.digitsMin ?? 6}
            onChange={e => onChange({ ...block, digitsMin: parseInt(e.target.value) || 1 })}
            className="input w-20 text-xs py-1" />
          <span className="text-xs text-gray-400">haneli ardışık sayı</span>
        </div>
      )}

      {block.type === 'extensions' && (
        <div>
          <ChipInput values={block.extensions ?? []} onChange={v => onChange({ ...block, extensions: v })} placeholder="sql, zip, dump, bak — Enter ile ekleyin" />
          <p className="text-[11px] text-gray-600 mt-1.5">Dosya/içerik bu uzantılarla biterse eşleşir.</p>
        </div>
      )}

      {block.type === 'regex' && (
        <div>
          <input value={block.raw ?? ''} onChange={e => onChange({ ...block, raw: e.target.value })}
            placeholder="\b[A-Z]{2}[0-9]{6}\b" className="input text-xs font-mono py-1.5" />
          <p className="text-[11px] text-amber-500/80 mt-1.5 flex items-center gap-1"><AlertCircle className="w-3 h-3" /> İleri düzey: RE2 söz dizimi (lookahead desteklenmez).</p>
        </div>
      )}
    </div>
  )
}

export default function RuleBuilder({ rule, index, onChange, onDelete }: {
  rule: PolicyRule; index: number; onChange: (r: PolicyRule) => void; onDelete: () => void
}) {
  const [addOpen, setAddOpen] = useState(false)
  const [showRegex, setShowRegex] = useState(false)
  const blocks: ConditionBlock[] = rule.builder?.blocks ?? []

  function update(newBlocks: ConditionBlock[]) {
    onChange({ ...rule, builder: { blocks: newBlocks }, pattern: blocksToPattern(newBlocks) })
  }
  function addBlock(type: BlockType) {
    update([...blocks, newBlock(type)])
    setAddOpen(false)
  }

  const evt = EVENT_TYPES.find(e => e.key === rule.type)
  const isCustomPattern = blocks.length === 0 && !!rule.pattern

  return (
    <div className="rounded-xl p-4 space-y-4" style={{ background: 'var(--s1)', border: '1px solid var(--line)' }}>
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Kural #{index + 1}</span>
        <button onClick={onDelete} className="btn-icon hover:!text-red-400" title="Kuralı sil"><Trash2 className="w-4 h-4" /></button>
      </div>

      {}
      <div>
        <p className="text-xs text-gray-400 mb-2">1. Hangi işlem izlensin?</p>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {EVENT_TYPES.map(e => (
            <button key={e.key} onClick={() => onChange({ ...rule, type: e.key })} title={e.hint}
              className={`flex flex-col items-center gap-1 px-2 py-2.5 rounded-lg border text-xs transition-all ${
                rule.type === e.key ? 'border-blue-500/50 bg-blue-500/10 text-blue-200' : 'border-gray-700 text-gray-400 hover:border-gray-600'
              }`}>
              <e.icon className="w-4 h-4" />
              <span className="text-[11px] text-center leading-tight">{e.label}</span>
            </button>
          ))}
        </div>
        {evt && <p className="text-[11px] text-gray-600 mt-1.5">{evt.hint}</p>}
      </div>

      {}
      <div>
        <p className="text-xs text-gray-400 mb-2">2. Şunlardan <span className="text-blue-400 font-medium">herhangi biri</span> bulunursa:</p>

        {isCustomPattern ? (
          <div className="rounded-lg p-3 text-xs text-amber-300 flex items-center justify-between" style={{ background: 'rgba(245,158,11,0.08)', border: '1px solid rgba(245,158,11,0.25)' }}>
            <span className="font-mono truncate">{rule.pattern}</span>
            <button onClick={() => update([])} className="text-amber-400 hover:text-amber-200 ml-2 shrink-0">bloklara çevir</button>
          </div>
        ) : (
          <div className="space-y-2">
            {blocks.map(b => (
              <BlockCard key={b.id} block={b}
                onChange={nb => update(blocks.map(x => x.id === b.id ? nb : x))}
                onDelete={() => update(blocks.filter(x => x.id !== b.id))} />
            ))}
            {blocks.length === 0 && (
              <p className="text-xs text-gray-600 py-2 text-center rounded-lg border border-dashed border-gray-700">Henüz koşul yok — aşağıdan ekleyin</p>
            )}
          </div>
        )}

        {}
        <div className="relative mt-2">
          <button onClick={() => setAddOpen(!addOpen)} className="btn-ghost text-xs border w-full justify-center" style={{ borderColor: 'var(--line)', borderStyle: 'dashed' }}>
            <Plus className="w-3.5 h-3.5" /> Koşul Ekle
          </button>
          {addOpen && (
            <>
              <div className="fixed inset-0 z-10" onClick={() => setAddOpen(false)} />
              <div className="absolute left-0 right-0 top-full mt-1 z-20 rounded-lg shadow-elevated p-1 animate-fade-in" style={{ background: 'var(--s3)', border: '1px solid var(--line)' }}>
                {BLOCK_MENU.map(m => (
                  <button key={m.type} onClick={() => addBlock(m.type)}
                    className="w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg hover:bg-white/5 text-left">
                    <m.icon className="w-4 h-4 text-blue-400 shrink-0" />
                    <div>
                      <div className="text-xs text-gray-200">{m.label}</div>
                      <div className="text-[10px] text-gray-500">{m.desc}</div>
                    </div>
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {}
      <div>
        <p className="text-xs text-gray-400 mb-2">3. Bulununca ne yapılsın?</p>
        <div className="grid grid-cols-4 gap-2">
          {ACTIONS.map(a => (
            <button key={a.key} data-on={rule.action === a.key} onClick={() => onChange({ ...rule, action: a.key })}
              title={a.desc}
              className={`flex flex-col items-center gap-0.5 px-2 py-2 rounded-lg border border-gray-700 text-gray-400 text-xs transition-all ${a.cls}`}>
              <span className="font-medium">{a.label}</span>
              <span className="text-[9px] leading-tight text-center opacity-70">{a.desc}</span>
            </button>
          ))}
        </div>
      </div>

      {}
      {!isCustomPattern && blocks.length > 0 && (
        <div>
          <button onClick={() => setShowRegex(!showRegex)} className="text-[11px] text-gray-500 hover:text-gray-300 flex items-center gap-1">
            {showRegex ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
            Üretilen teknik desen (regex)
          </button>
          {showRegex && (
            <pre className="mt-1.5 p-2 rounded-lg text-[10px] font-mono text-gray-400 overflow-x-auto" style={{ background: 'var(--s0)', border: '1px solid var(--line)' }}>
              {blocks.map(b => blockToRegex(b)).filter(Boolean).map((r, i) => <div key={i}>{r}</div>)}
            </pre>
          )}
        </div>
      )}
    </div>
  )
}
