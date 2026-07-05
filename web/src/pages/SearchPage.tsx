import { useState, type FormEvent } from 'react'
import { Search, Database, Clock } from 'lucide-react'
import { searchAPI } from '../api/client'

export default function SearchPage() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<Array<Record<string, unknown>>>([])
  const [loading, setLoading] = useState(false)
  const [searched, setSearched] = useState(false)
  const [error, setError] = useState('')
  const [elapsed, setElapsed] = useState(0)

  async function handleSearch(e: FormEvent) {
    e.preventDefault()
    if (!query.trim()) return
    setLoading(true)
    setError('')
    const start = Date.now()
    try {
      const { data } = await searchAPI.query(query.trim())
      setResults(data.results)
      setElapsed(Date.now() - start)
      setSearched(true)
    } catch {
      setError('Arama hatası. OpenSearch bağlı mı kontrol edin.')
      setResults([])
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center gap-3">
        <h1 className="text-xl font-bold text-white">OpenSearch Arama</h1>
        <div className="flex items-center gap-1.5 text-xs text-gray-500 bg-gray-800 px-2 py-1 rounded-md border border-gray-700">
          <Database className="w-3 h-3 text-blue-400" />
          linuxdlp-events
        </div>
      </div>

      {}
      <form onSubmit={handleSearch} className="card">
        <div className="flex gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
            <input
              type="text"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder='Arama sorgusu (örn: "kredi kartı", "tckn", agent hostname...)'
              className="input pl-10"
              autoFocus
            />
          </div>
          <button type="submit" disabled={loading} className="btn-primary flex items-center gap-2 px-6">
            {loading
              ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
              : <Search className="w-4 h-4" />}
            Ara
          </button>
        </div>
        <div className="flex gap-2 mt-3 flex-wrap">
          {['clipboard_sensitive', 'ocr_sensitive_data', 'email_sensitive', 'usb_connect', 'critical'].map(hint => (
            <button
              key={hint}
              type="button"
              onClick={() => setQuery(hint)}
              className="text-xs text-gray-500 hover:text-blue-400 bg-gray-800 hover:bg-gray-700 px-2 py-1 rounded-md border border-gray-700 transition-colors"
            >
              {hint}
            </button>
          ))}
        </div>
      </form>

      {error && (
        <div className="card border-red-800/50 text-red-400 text-sm">{error}</div>
      )}

      {}
      {searched && (
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-xs text-gray-500">
            <Clock className="w-3.5 h-3.5" />
            {results.length} sonuç, {elapsed} ms
          </div>

          {results.length === 0 && (
            <div className="card text-center text-gray-600 py-8">
              <Search className="w-8 h-8 mx-auto mb-2 text-gray-700" />
              <p>"{query}" için sonuç bulunamadı</p>
            </div>
          )}

          {results.map((hit, i) => (
            <div key={i} className="card font-mono text-xs">
              <div className="flex items-center gap-3 mb-2">
                <span className={`px-2 py-0.5 rounded-full border text-xs ${
                  hit.severity === 'critical' ? 'bg-red-900/40 text-red-400 border-red-800' :
                  hit.severity === 'warning'  ? 'bg-yellow-900/40 text-yellow-400 border-yellow-800' :
                  'bg-blue-900/40 text-blue-400 border-blue-800'
                }`}>{String(hit.severity ?? 'info')}</span>
                <span className="text-gray-400">{String(hit.type ?? '—').replace(/_/g, ' ')}</span>
                <span className="ml-auto text-gray-600">{String(hit['@timestamp'] ?? '—').slice(0, 19)}</span>
              </div>
              <pre className="text-gray-400 overflow-x-auto whitespace-pre-wrap break-all">
                {JSON.stringify(hit, null, 2)}
              </pre>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
