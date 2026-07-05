package api

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
)

// EventBroker in-process yayın/abone: worker bir olay işleyince Publish çağırır,
// SSE ile bağlı admin panelleri anında bildirim alır. Redis pub/sub yerine
// in-process — tek sunucu için yeterli, bağımlılıksız. Yavaş/kopan istemci
// tampon dolunca düşürülür (yayıncı asla bloklanmaz).
type EventBroker struct {
	mu   sync.RWMutex
	subs map[int]chan []byte
	next int
}

func NewEventBroker() *EventBroker {
	return &EventBroker{subs: make(map[int]chan []byte)}
}

func (b *EventBroker) subscribe() (int, chan []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.next
	b.next++
	ch := make(chan []byte, 64)
	b.subs[id] = ch
	return id, ch
}

func (b *EventBroker) unsubscribe(id int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.subs[id]; ok {
		close(ch)
		delete(b.subs, id)
	}
}

// Publish olayı tüm abonelere iletmeye çalışır; tamponu dolu abone atlanır.
func (b *EventBroker) Publish(payload []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subs {
		select {
		case ch <- payload:
		default:
			// Yavaş istemci: bu olayı kaçırır (panel zaten periyodik refetch yapar).
		}
	}
}

// PublishEvent bir olay modelini SSE mesajına çevirip yayınlar.
func (b *EventBroker) PublishEvent(e models.Event) {
	msg, err := json.Marshal(map[string]any{
		"id":        e.ID,
		"agent_id":  e.AgentID,
		"type":      e.Type,
		"severity":  e.Severity,
		"details":   json.RawMessage(e.Details),
		"timestamp": e.Timestamp,
	})
	if err != nil {
		return
	}
	b.Publish(msg)
}

// SubscriberCount aktif SSE abonesi sayısı (metrik/teşhis için).
func (b *EventBroker) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}

// Stream Server-Sent Events uç noktası. Admin paneli EventSource ile bağlanır
// ve yeni olayları anında alır (15 sn polling yerine gerçek zamanlı).
func (b *EventBroker) Stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming desteklenmiyor")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // nginx ara belleklemesini kapat

	id, ch := b.subscribe()
	defer b.unsubscribe(id)

	// Bağlantı kurulduğunu bildir.
	w.Write([]byte(": bağlandı\n\n"))
	flusher.Flush()

	// Ara bağlantı/proxy'lerin bağlantıyı düşürmesini önlemek için heartbeat.
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-keepalive.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		case msg, ok := <-ch:
			if !ok {
				return
			}
			w.Write([]byte("event: dlp_event\ndata: "))
			w.Write(msg)
			w.Write([]byte("\n\n"))
			flusher.Flush()
		}
	}
}

// eventBroker paket düzeyinde tekil broker; worker ve API aynı örneği paylaşır.
var (
	eventBroker     *EventBroker
	eventBrokerOnce sync.Once
)

// SharedEventBroker tekil broker'ı döndürür (worker olay işleyince Publish eder,
// SSE handler abone olur).
func SharedEventBroker() *EventBroker {
	eventBrokerOnce.Do(func() {
		eventBroker = NewEventBroker()
		log.Info().Msg("SSE olay yayıncısı hazır")
	})
	return eventBroker
}
