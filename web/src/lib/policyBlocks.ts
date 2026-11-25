export type BlockType = 'preset' | 'keywords' | 'digits' | 'extensions' | 'regex'

export interface ConditionBlock {
  id: string
  type: BlockType
  preset?: string
  keywords?: string[]
  digitsMin?: number
  extensions?: string[]
  raw?: string
}

export interface RuleBuilderData {
  blocks: ConditionBlock[]
}

export interface PresetDef {
  key: string
  label: string
  desc: string
  regex: string
  sample: string
}

export const PRESETS: PresetDef[] = [
  { key: 'tckn',        label: 'TC Kimlik No',  desc: '11 haneli T.C. kimlik numarası', regex: '\\b[1-9][0-9]{10}\\b', sample: '10000000146' },
  { key: 'iban_tr',     label: 'IBAN (TR)',     desc: 'Türkiye IBAN numarası',          regex: '\\bTR[\\s\\-]?[0-9]{2}(?:[\\s\\-]?[0-9]{4}){5}[\\s\\-]?[0-9]{2}\\b', sample: 'TR33 0006 1005 1978 6457 8413 26' },
  { key: 'vkn',         label: 'Vergi No (VKN)', desc: '10 haneli vergi kimlik no',     regex: '\\b[0-9]{10}\\b', sample: '1234567890' },
  { key: 'credit_card', label: 'Kredi Kartı',   desc: 'Visa/MC/Amex/Discover',          regex: '\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b', sample: '4111 1111 1111 1111' },
  { key: 'email',       label: 'E-posta',       desc: 'E-posta adresi',                 regex: '\\b[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}\\b', sample: 'ad.soyad@sirket.com' },
  { key: 'phone_tr',    label: 'Telefon (TR)',  desc: 'Cep telefonu numarası',          regex: '\\b0?5[0-9]{2}[\\s\\-]?[0-9]{3}[\\s\\-]?[0-9]{2}[\\s\\-]?[0-9]{2}\\b', sample: '0532 123 45 67' },
  { key: 'ipv4',        label: 'IP Adresi',     desc: 'IPv4 adresi',                    regex: '\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b', sample: '192.168.1.10' },
]

export function presetByKey(key?: string): PresetDef | undefined {
  return PRESETS.find(p => p.key === key)
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function blockToRegex(b: ConditionBlock): string {
  switch (b.type) {
    case 'preset':
      return presetByKey(b.preset)?.regex ?? ''
    case 'keywords': {
      const words = (b.keywords ?? []).map(w => escapeRegex(w.trim())).filter(Boolean)
      if (words.length === 0) return ''
      return `(?i:${words.join('|')})`
    }
    case 'digits': {
      const n = Math.max(1, b.digitsMin ?? 4)
      return `\\b[0-9]{${n},}\\b`
    }
    case 'extensions': {
      const ex = (b.extensions ?? []).map(e => escapeRegex(e.trim().replace(/^\./, ''))).filter(Boolean)
      if (ex.length === 0) return ''
      return `(?i:\\.(?:${ex.join('|')})$)`
    }
    case 'regex':
      return (b.raw ?? '').trim()
    default:
      return ''
  }
}

export function blocksToPattern(blocks: ConditionBlock[]): string {
  const parts = blocks.map(blockToRegex).filter(Boolean)
  if (parts.length === 0) return ''
  if (parts.length === 1) return parts[0]
  return parts.map(p => `(?:${p})`).join('|')
}

export function describeBlock(b: ConditionBlock): string {
  switch (b.type) {
    case 'preset':
      return presetByKey(b.preset)?.label ?? 'Hazır desen'
    case 'keywords':
      return `Şu kelimeler: ${(b.keywords ?? []).join(', ') || '—'}`
    case 'digits':
      return `${b.digitsMin ?? 4}+ haneli sayı`
    case 'extensions':
      return `Dosya türü: ${(b.extensions ?? []).join(', ') || '—'}`
    case 'regex':
      return `Özel desen: ${b.raw ?? '—'}`
    default:
      return ''
  }
}

export function newBlock(type: BlockType): ConditionBlock {
  const id = crypto.randomUUID()
  switch (type) {
    case 'preset':     return { id, type, preset: 'tckn' }
    case 'keywords':   return { id, type, keywords: [] }
    case 'digits':     return { id, type, digitsMin: 6 }
    case 'extensions': return { id, type, extensions: [] }
    case 'regex':      return { id, type, raw: '' }
  }
}

// ── Hazır politika şablonları ─────────────────────────────────────────
// Tek tıkla kurulan yaygın uyum senaryoları. Her şablon, RuleBuilder'ın
// anladığı blok yapısında kurallar üretir; kullanıcı sonra düzenleyebilir.
export interface PolicyTemplate {
  key: string
  name: string
  desc: string
  icon: string // lucide ikon adı (Policies sayfası eşler)
  build: () => TemplateRule[]
}

export interface TemplateRule {
  id: string
  type: string
  pattern: string
  action: 'log' | 'alert' | 'block' | 'notify' | 'justify'
  builder: RuleBuilderData
}

function presetRule(type: string, presetKey: string, action: TemplateRule['action']): TemplateRule {
  const preset = presetByKey(presetKey)
  return {
    id: crypto.randomUUID(),
    type,
    pattern: preset?.regex ?? '',
    action,
    builder: { blocks: [{ id: crypto.randomUUID(), type: 'preset', preset: presetKey }] },
  }
}

function keywordRule(type: string, keywords: string[], action: TemplateRule['action']): TemplateRule {
  return {
    id: crypto.randomUUID(),
    type,
    pattern: blocksToPattern([{ id: crypto.randomUUID(), type: 'keywords', keywords }]),
    action,
    builder: { blocks: [{ id: crypto.randomUUID(), type: 'keywords', keywords }] },
  }
}

function extensionRule(type: string, extensions: string[], action: TemplateRule['action']): TemplateRule {
  return {
    id: crypto.randomUUID(),
    type,
    pattern: blocksToPattern([{ id: crypto.randomUUID(), type: 'extensions', extensions }]),
    action,
    builder: { blocks: [{ id: crypto.randomUUID(), type: 'extensions', extensions }] },
  }
}

export const POLICY_TEMPLATES: PolicyTemplate[] = [
  {
    key: 'kvkk',
    name: 'KVKK — Kişisel Veri Koruması',
    desc: 'TC Kimlik No, IBAN, telefon ve e-posta içeren dosya/pano/e-posta aktarımlarını yakalar.',
    icon: 'ShieldCheck',
    build: () => [
      presetRule('file_transfer', 'tckn', 'alert'),
      presetRule('clipboard_sensitive', 'tckn', 'notify'),
      presetRule('file_transfer', 'iban_tr', 'alert'),
      presetRule('email_sensitive', 'tckn', 'alert'),
    ],
  },
  {
    key: 'pci',
    name: 'PCI-DSS — Kart Verisi',
    desc: 'Kredi kartı numaralarının dosya, pano ve ağ üzerinden sızmasını tespit eder; dosyada yazıldıktan sonra karantinaya alır, pano/ağda yalnızca raporlar.',
    icon: 'CreditCard',
    build: () => [
      presetRule('file_transfer', 'credit_card', 'block'),
      presetRule('clipboard_sensitive', 'credit_card', 'block'),
      presetRule('network_upload', 'credit_card', 'alert'),
    ],
  },
  {
    key: 'source_code',
    name: 'Kaynak Kod Sızıntısı',
    desc: 'Kaynak kod dosyalarının (.go, .py, .js, .java…) dışarı transferini izler.',
    icon: 'Code',
    build: () => [
      extensionRule('file_transfer', ['.go', '.py', '.js', '.ts', '.java', '.c', '.cpp', '.rb', '.php', '.rs'], 'alert'),
      keywordRule('file_transfer', ['BEGIN RSA PRIVATE KEY', 'BEGIN OPENSSH PRIVATE KEY', 'api_key', 'secret_key'], 'block'),
    ],
  },
  {
    key: 'confidential',
    name: 'Gizli Belge İbaresi',
    desc: '"Gizli", "Çok Gizli", "Confidential" ibaresi taşıyan belgeleri işaretler.',
    icon: 'FileWarning',
    build: () => [
      keywordRule('file_transfer', ['GİZLİ', 'ÇOK GİZLİ', 'CONFIDENTIAL', 'TASNİF DIŞI', 'HİZMETE ÖZEL'], 'alert'),
    ],
  },
  {
    key: 'exfil_channels',
    name: 'Sızıntı Kanalları',
    desc: 'USB, ekran görüntüsü ve riskli uygulamalar üzerinden veri kaçışını gözler.',
    icon: 'Usb',
    build: () => [
      { id: crypto.randomUUID(), type: 'usb_transfer', pattern: '.*', action: 'alert', builder: { blocks: [] } },
      { id: crypto.randomUUID(), type: 'screenshot_attempt', pattern: '.*', action: 'notify', builder: { blocks: [] } },
    ],
  },
]

export function pathToExclusion(input: string): { type: 'path' | 'pattern' | 'process'; value: string; label: string } {
  const trimmed = input.trim()
  if (trimmed.includes('*')) {
    const re = '^' + trimmed.split('*').map(escapeRegex).join('[^/]*')
    return { type: 'pattern', value: re, label: trimmed }
  }
  return { type: 'path', value: trimmed, label: trimmed }
}
