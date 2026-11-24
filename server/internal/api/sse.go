package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
)

// EventBroker in-process yayın/abone: worker bir olay işleyince Publish çağırır,
// SSE ile bağlı admin panelleri anında bildirim alır. Redis pub/sub yerine
// in-process — tek sunucu için yeterli, bağımlılıksız. Yavaş/kopan istemci
// tampon dolunca düşürülür (yayıncı asla bloklanmaz).
type EventBroker struct {
	mu   sync.RWMutex
	subs map[int]*subscriber
	next int

	tickets *auth.TicketStore
	guard   *auth.Guard
}

// subscriber bağlantıyı kullanıcı id'siyle tutar; CloseUser cancel ile akışı keser.
type subscriber struct {
	ch     chan []byte
	userID string
	cancel context.CancelFunc
}

func NewEventBroker() *EventBroker {
	return &EventBroker{subs: make(map[int]*subscriber), tickets: auth.NewTicketStore()}
}

// WithGuard bağlı akışların kullanıcı durumunu (pasif/token iptali) denetlemesi için guard'ı bağlar.
func (b *EventBroker) WithGuard(g *auth.Guard) *EventBroker {
	b.guard = g
	return b
}

func (b *EventBroker) subscribe(userID string, cancel context.CancelFunc) (int, chan []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.next
	b.next++
	ch := make(chan []byte, 64)
	b.subs[id] = &subscriber{ch: ch, userID: userID, cancel: cancel}
	return id, ch
}

func (b *EventBroker) unsubscribe(id int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if sb, ok := b.subs[id]; ok {
		close(sb.ch)
		delete(b.subs, id)
	}
}

// CloseUser kullanıcının açık tüm akışlarını keser (logout).
func (b *EventBroker) CloseUser(userID string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, sb := range b.subs {
		if sb.userID == userID {
			sb.cancel()
		}
	}
}

// StreamTicket (JWT'li) 30 sn geçerli, tek kullanımlık SSE bileti verir: EventSource
// header gönderemez, uzun ömürlü access token'ı URL'ye koymak yerine bilet kullanılır.
func (b *EventBroker) StreamTicket(w http.ResponseWriter, r *http.Request) {
	c := auth.GetClaims(r.Context())
	if c == nil {
		writeError(w, http.StatusUnauthorized, "yetkisiz")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket": b.tickets.Issue(c.ActorID), "expires_in": int(auth.TicketTTL.Seconds()),
	})
}

// streamAlive akış açıldıktan sonra kullanıcı pasifleştirildiyse ya da tokens_valid_after
// (parola/MFA sıfırlama) ilerlediyse false.
func streamAlive(st auth.UserState, startedAt time.Time) bool {
	return st.Active && !st.TokensValidAfter.Truncate(time.Second).After(startedAt)
}

// streamRecheck guard önbelleği 30 sn; toplam kopma gecikmesi ≤60 sn.
const streamRecheck = 30 * time.Second

// Publish olayı tüm abonelere iletmeye çalışır; tamponu dolu abone atlanır.
func (b *EventBroker) Publish(payload []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, sb := range b.subs {
		select {
		case sb.ch <- payload:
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
	userID, ok := b.tickets.Redeem(r.URL.Query().Get("ticket"))
	if !ok {
		writeError(w, http.StatusUnauthorized, "geçersiz veya süresi dolmuş bilet")
		return
	}
	startedAt := time.Now().UTC()
	if b.guard != nil {
		if st, err := b.guard.User(userID); err != nil || !streamAlive(st, startedAt) {
			writeError(w, http.StatusUnauthorized, "geçersiz oturum")
			return
		}
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming desteklenmiyor")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // nginx ara belleklemesini kapat

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	id, ch := b.subscribe(userID, cancel)
	defer b.unsubscribe(id)

	// Bağlantı kurulduğunu bildir.
	w.Write([]byte(": bağlandı\n\n"))
	flusher.Flush()

	// Ara bağlantı/proxy'lerin bağlantıyı düşürmesini önlemek için heartbeat.
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	recheck := time.NewTicker(streamRecheck)
	defer recheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-recheck.C:
			if b.guard != nil {
				if st, err := b.guard.User(userID); err != nil || !streamAlive(st, startedAt) {
					return
				}
			}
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
