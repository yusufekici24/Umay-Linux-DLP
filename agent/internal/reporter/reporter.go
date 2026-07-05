package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/linuxdlp/agent/internal/netutil"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type Reporter struct {
	serverURL  string
	agentID    string
	hostname   string
	httpClient *http.Client

	mu    sync.Mutex
	token string

	queue  []apitypes.Event
	cfg    Config
	buffer *DiskBuffer

	online atomic.Int32

	replaying atomic.Int32

	sentTotal atomic.Int64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

type ReporterStats struct {
	SentTotal    int64 `json:"sent_total"`
	EventsQueued int   `json:"events_queued"`
	BufferSizeMB int64 `json:"buffer_size_mb"`
	Online       bool  `json:"online"`
}

func (r *Reporter) Stats() ReporterStats {
	r.mu.Lock()
	queued := len(r.queue)
	r.mu.Unlock()

	var bufSizeMB int64
	if r.buffer != nil {
		bufSizeMB = r.buffer.Size() / (1024 * 1024)
	}
	return ReporterStats{
		SentTotal:    r.sentTotal.Load(),
		EventsQueued: queued,
		BufferSizeMB: bufSizeMB,
		Online:       r.online.Load() == 1,
	}
}

type Config struct {
	BatchSize    int
	FlushSeconds int
	MaxQueueSize int
	BufferDir    string
	BufferMaxMB  int64
}

func New(serverURL, agentID string, httpClient *http.Client, cfg Config) *Reporter {
	hostname, _ := os.Hostname()
	r := &Reporter{
		serverURL:  serverURL,
		agentID:    agentID,
		hostname:   hostname,
		httpClient: httpClient,
		cfg:        cfg,
		queue:      make([]apitypes.Event, 0, cfg.BatchSize),
		stopCh:     make(chan struct{}),
	}
	r.online.Store(1)

	if cfg.BufferDir != "" {
		buf, err := NewDiskBuffer(cfg.BufferDir, cfg.BufferMaxMB)
		if err != nil {
			log.Error().Err(err).Msg("disk buffer oluşturulamadı, yalnızca bellek kullanılacak")
		} else {
			r.buffer = buf
			log.Info().
				Str("dir", cfg.BufferDir).
				Int64("max_mb", cfg.BufferMaxMB).
				Msg("disk buffer etkin")
		}
	}

	return r
}

func (r *Reporter) SetToken(token string) {
	r.mu.Lock()
	r.token = token
	r.mu.Unlock()
}

func (r *Reporter) SetBufferMaxMB(mb int64) {
	if r.buffer != nil {
		r.buffer.SetMaxMB(mb)
	}
}

func (r *Reporter) Start() {
	r.wg.Add(2)
	go r.flushLoop()
	go r.replayLoop()

	if r.buffer != nil {
		go func() {
			time.Sleep(2 * time.Second)
			r.replayBuffer()
		}()
	}
}

func (r *Reporter) Stop() {
	close(r.stopCh)
	r.wg.Wait()
	r.flush()
}

func (r *Reporter) Send(event apitypes.Event) {
	if event.AgentID == "" {
		event.AgentID = r.agentID
	}

	if event.Details == nil {
		event.Details = make(map[string]string)
	}
	if event.Details["hostname"] == "" {
		event.Details["hostname"] = r.hostname
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.online.Load() == 0 && r.buffer != nil {
		if err := r.buffer.Write(event); err != nil {
			log.Error().Err(err).Msg("disk buffer yazma hatası")
		}
		return
	}

	if len(r.queue) >= r.cfg.MaxQueueSize {

		if r.buffer != nil {
			_ = r.buffer.Write(event)
		}
		log.Warn().Msg("reporter kuyruğu dolu, olay diske yazıldı")
		return
	}

	r.queue = append(r.queue, event)

	if len(r.queue) >= r.cfg.BatchSize {
		events := r.drainLocked()
		go r.sendBatch(events, true)
	}
}

func (r *Reporter) flushLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(time.Duration(r.cfg.FlushSeconds) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			r.flush()
		case <-r.stopCh:
			return
		}
	}
}

func (r *Reporter) replayLoop() {
	defer r.wg.Done()
	backoff := netutil.NewBackoff(10*time.Second, 15*time.Minute)

	for {
		var wait time.Duration
		if r.online.Load() == 1 {
			backoff.Reset()
			wait = 10 * time.Second
		} else {
			wait = backoff.Next()
		}

		select {
		case <-time.After(wait):
			if r.buffer != nil {
				r.replayBuffer()
			}
		case <-r.stopCh:
			return
		}
	}
}

func (r *Reporter) NotifyOnline() {
	if r.online.Swap(1) == 0 {

		if r.buffer != nil {
			go r.replayBuffer()
		}
		log.Info().Msg("sunucu bağlantısı yeniden kuruldu, disk buffer gönderiliyor")
	}
}

// markOffline çevrimdışı durumuna geçer ve yalnızca geçiş anında (online→offline)
// bir kez uyarı loglar. Böylece sunucu erişilemezken her denemede log üretilmez.
func (r *Reporter) markOffline() {
	if r.online.Swap(0) == 1 {
		log.Warn().Msg("sunucu bağlantısı kesildi, olaylar diske tamponlanıyor (yeniden bağlanınca gönderilecek)")
	}
}

// Kick ağ durumu değiştiğinde (netwatch) çağrılır; bekleyen disk buffer'ı hemen
// göndermeyi dener. Sürekli zamanlayıcı yerine olay-tabanlı tetikleme sağlar.
func (r *Reporter) Kick() {
	if r.buffer != nil {
		go r.replayBuffer()
	}
}

func (r *Reporter) replayBuffer() {

	if !r.replaying.CompareAndSwap(0, 1) {
		return
	}
	defer r.replaying.Store(0)

	events, files, err := r.buffer.ReadAll()
	if err != nil {
		log.Warn().Err(err).Msg("disk buffer okunamadı")
		return
	}
	if len(events) == 0 {
		return
	}

	log.Info().
		Int("count", len(events)).
		Int("files", len(files)).
		Msg("disk buffer olayları tekrar gönderiliyor")

	const batchSize = 50
	allSent := true
	for i := 0; i < len(events); i += batchSize {
		end := i + batchSize
		if end > len(events) {
			end = len(events)
		}
		if !r.sendBatch(events[i:end], false) {
			allSent = false
			log.Debug().
				Int("batch_start", i).
				Int("remaining", len(events)-i).
				Msg("replay batch başarısız, dosyalar korunuyor — ağ değişince/backoff sonrası tekrar denenecek")
			break
		}
	}

	if allSent {
		r.buffer.DeleteFiles(files)
		log.Info().
			Int("count", len(events)).
			Int("files", len(files)).
			Msg("disk buffer olayları başarıyla gönderildi, dosyalar silindi")
	}
}

func (r *Reporter) flush() {
	r.mu.Lock()
	events := r.drainLocked()
	r.mu.Unlock()

	if len(events) > 0 {
		r.sendBatch(events, true)
	}
}

func (r *Reporter) drainLocked() []apitypes.Event {
	if len(r.queue) == 0 {
		return nil
	}
	events := make([]apitypes.Event, len(r.queue))
	copy(events, r.queue)
	r.queue = r.queue[:0]
	return events
}

func (r *Reporter) sendBatch(events []apitypes.Event, saveToDiskOnFail bool) bool {
	batch := apitypes.EventBatch{
		AgentID: r.agentID,
		Events:  events,
	}

	body, err := json.Marshal(batch)
	if err != nil {
		log.Error().Err(err).Msg("olay batch marshal hatası")
		return false
	}

	r.mu.Lock()
	token := r.token
	r.mu.Unlock()

	url := r.serverURL + "/api/v1/events"
	backoff := time.Second
	maxRetries := 3

	for attempt := 0; attempt < maxRetries; attempt++ {
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			break
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := r.httpClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				r.online.Store(1)
				r.sentTotal.Add(int64(len(events)))
				log.Debug().Int("count", len(events)).Msg("olaylar gönderildi")
				return true
			}
			log.Debug().Int("status", resp.StatusCode).Msg("sunucu hata döndü")
		} else {
			// Bağlantı hatası: çevrimdışı işaretle (geçişte bir kez loglar),
			// her deneme için ayrı uyarı üretme.
			log.Debug().Err(err).Int("attempt", attempt+1).Msg("sunucuya bağlanılamadı")
			r.markOffline()
		}

		if attempt < maxRetries-1 {
			time.Sleep(backoff)
			backoff *= 2
		}
	}

	r.markOffline()
	if saveToDiskOnFail && r.buffer != nil {
		for _, e := range events {
			if err := r.buffer.Write(e); err != nil {
				log.Error().Err(err).Msg("disk buffer yazma hatası")
			}
		}
		log.Warn().
			Int("count", len(events)).
			Int64("buffer_mb", r.buffer.Size()/1024/1024).
			Msg("olaylar diske yazıldı (sunucu erişilemez)")
	} else if saveToDiskOnFail {
		log.Error().Int("count", len(events)).Msg("disk buffer yok, olaylar kayboldu")
	}

	return false
}

var _ = fmt.Sprintf
