import { useEffect, useRef, useState } from 'react'
import type { DLPEvent } from '../api/client'

const BASE = import.meta.env.VITE_API_URL ?? ''

// SSE canlı olay akışı: sunucudaki /api/v1/events/stream ucuna EventSource ile
// bağlanır ve yeni olayları anlık iletir. EventSource header gönderemediğinden
// JWT query param olarak eklenir. Bağlantı koparsa otomatik yeniden bağlanır.
export function useEventStream(onEvent: (e: DLPEvent) => void, enabled = true) {
  const [connected, setConnected] = useState(false)
  const cbRef = useRef(onEvent)
  useEffect(() => { cbRef.current = onEvent })

  useEffect(() => {
    if (!enabled) return
    const token = localStorage.getItem('dlp_token')
    if (!token) return

    let es: EventSource | null = null
    let retry: ReturnType<typeof setTimeout> | null = null
    let closed = false

    function connect() {
      // Yeniden bağlanmada güncel (refresh edilmiş) token kullanılır.
      const cur = localStorage.getItem('dlp_token') ?? token!
      es = new EventSource(`${BASE}/api/v1/events/stream?access_token=${encodeURIComponent(cur)}`)
      es.onopen = () => setConnected(true)
      es.addEventListener('dlp_event', (ev) => {
        try {
          cbRef.current(JSON.parse((ev as MessageEvent).data))
        } catch {
          // bozuk kare — yoksay
        }
      })
      es.onerror = () => {
        setConnected(false)
        es?.close()
        if (!closed) retry = setTimeout(connect, 5000)
      }
    }
    connect()

    return () => {
      closed = true
      if (retry) clearTimeout(retry)
      es?.close()
    }
  }, [enabled])

  return { connected }
}
