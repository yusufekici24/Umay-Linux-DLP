import { useEffect, useRef, useState } from 'react'
import { authAPI, hasAccessToken, type DLPEvent } from '../api/client'

const BASE = import.meta.env.VITE_API_URL ?? ''

// SSE canlı olay akışı: sunucudaki /api/v1/events/stream ucuna EventSource ile
// bağlanır ve yeni olayları anlık iletir. EventSource header gönderemediğinden
// 30 sn'lik tek kullanımlık bilet (stream-ticket) query param olarak eklenir; access
// token URL'ye girmez. Bağlantı koparsa yeni biletle otomatik yeniden bağlanır.
export function useEventStream(onEvent: (e: DLPEvent) => void, enabled = true) {
  const [connected, setConnected] = useState(false)
  const cbRef = useRef(onEvent)
  useEffect(() => { cbRef.current = onEvent })

  useEffect(() => {
    if (!enabled) return
    if (!hasAccessToken()) return

    let es: EventSource | null = null
    let retry: ReturnType<typeof setTimeout> | null = null
    let closed = false

    async function connect() {
      let ticket: string
      try {
        ticket = (await authAPI.streamTicket()).data.ticket
      } catch {
        if (!closed) retry = setTimeout(connect, 5000)
        return
      }
      if (closed) return
      es = new EventSource(`${BASE}/api/v1/events/stream?ticket=${encodeURIComponent(ticket)}`)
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
