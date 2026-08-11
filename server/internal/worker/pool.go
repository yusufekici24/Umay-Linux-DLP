package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/notify"
	"github.com/linuxdlp/server/internal/search"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

const (
	EventQueueKey = "dlp:events:queue"
	AlertQueueKey = "dlp:alerts:queue"
	DeadLetterKey = "dlp:events:dead"
	// ProcessingPrefix her worker'ın "işleniyor" listesinin öneki. BLMOVE ile
	// iş buraya atomik taşınır; başarıda LREM ile silinir. Süreç çökerse iş
	// burada kalır ve açılışta ana kuyruğa geri alınır (en-az-bir-kez teslim).
	ProcessingPrefix = "dlp:events:processing:"
	maxRetries       = 3
)

func processingKey(id int) string {
	return ProcessingPrefix + strconv.Itoa(id)
}

type EventJob struct {
	Event    models.Event `json:"event"`
	AgentID  string       `json:"agent_id"`
	Attempts int          `json:"attempts"`
}

type Pool struct {
	workers   int
	db        *gorm.DB
	rdb       *redis.Client
	search    *search.Client
	notifier  *notify.Notifier
	stopCh    chan struct{}
	metrics   *Metrics
	publisher func(models.Event) // SSE canlı yayın (opsiyonel)
}

// WithPublisher işlenen her olayı iletecek callback'i ayarlar (SSE için).
func (p *Pool) WithPublisher(fn func(models.Event)) *Pool {
	p.publisher = fn
	return p
}

func NewPool(workers int, db *gorm.DB, rdb *redis.Client, searchClient *search.Client, notifier *notify.Notifier) *Pool {
	if workers <= 0 {
		workers = 4
	}
	return &Pool{
		workers:  workers,
		db:       db,
		rdb:      rdb,
		search:   searchClient,
		notifier: notifier,
		stopCh:   make(chan struct{}),
		metrics:  &Metrics{},
	}
}

func (p *Pool) Start(ctx context.Context) {
	log.Info().Int("workers", p.workers).Msg("event worker havuzu başlatıldı")
	// Önceki çalışmadan (çökme/kill) kalan yetim işleri geri al.
	if n := p.reclaimOrphans(ctx); n > 0 {
		log.Warn().Int("reclaimed", n).Msg("yetim işler ana kuyruğa geri alındı (çökme kurtarma)")
	}
	for i := 0; i < p.workers; i++ {
		go p.runWorker(ctx, i)
	}
	go p.runAlertWorker(ctx)
	if p.search != nil {
		go p.runIndexRetryWorker(ctx)
	}
}

// reclaimOrphans processing:* listelerinde kalan işleri ana kuyruğa geri taşır.
// Açılışta bir kez çalışır — bir önceki süreç işi BLMOVE ile aldıktan sonra
// LREM'den önce çökmüşse iş kaybolmaz.
func (p *Pool) reclaimOrphans(ctx context.Context) int {
	total := 0
	iter := p.rdb.Scan(ctx, 0, ProcessingPrefix+"*", 100).Iterator()
	for iter.Next(ctx) {
		key := iter.Val()
		for {
			// processing listesinin sağından ana kuyruğun soluna atomik taşı.
			_, err := p.rdb.LMove(ctx, key, EventQueueKey, "RIGHT", "LEFT").Result()
			if err == redis.Nil || err != nil {
				break
			}
			total++
		}
	}
	return total
}

func (p *Pool) Stop() {
	close(p.stopCh)
}

func (p *Pool) Enqueue(ctx context.Context, event models.Event) error {
	job := EventJob{Event: event, AgentID: event.AgentID}
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	return p.rdb.LPush(ctx, EventQueueKey, data).Err()
}

func (p *Pool) QueueDepth(ctx context.Context) (int64, error) {
	return p.rdb.LLen(ctx, EventQueueKey).Result()
}

func (p *Pool) DeadLetterDepth(ctx context.Context) (int64, error) {
	return p.rdb.LLen(ctx, DeadLetterKey).Result()
}

// RequeueDeadLetters dead-letter'daki işleri deneme sayacını sıfırlayarak ana
// kuyruğa geri taşır (örn. DB kesintisi giderildikten sonra operatör tetikler).
// Çözümlenemeyen (bozuk JSON) kayıtlar sonsuz döngüyü önlemek için atılır.
func (p *Pool) RequeueDeadLetters(ctx context.Context, max int) (int, error) {
	moved := 0
	for moved < max {
		data, err := p.rdb.RPop(ctx, DeadLetterKey).Result()
		if err == redis.Nil {
			break
		}
		if err != nil {
			return moved, err
		}
		var job EventJob
		if err := json.Unmarshal([]byte(data), &job); err != nil {
			log.Error().Err(err).Msg("dead-letter kaydı çözümlenemedi, atlandı")
			continue
		}
		job.Attempts = 0
		out, err := json.Marshal(job)
		if err != nil {
			continue
		}
		if err := p.rdb.LPush(ctx, EventQueueKey, out).Err(); err != nil {
			return moved, err
		}
		moved++
	}
	return moved, nil
}

func (p *Pool) runWorker(ctx context.Context, id int) {
	log.Debug().Int("worker_id", id).Msg("event worker başlatıldı")
	procKey := processingKey(id)

	for {
		select {
		case <-p.stopCh:
			return
		default:
		}

		// BLMOVE: işi ana kuyruktan bu worker'ın "işleniyor" listesine atomik
		// taşı. Süreç bundan sonra çökse bile iş processing listesinde durur ve
		// açılışta reclaimOrphans ile geri alınır (BRPOP'ta iş kaybı riski yok).
		payload, err := p.rdb.BLMove(ctx, EventQueueKey, procKey, "RIGHT", "LEFT", 2*time.Second).Result()
		if err == redis.Nil {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Error().Err(err).Int("worker_id", id).Msg("Redis BLMOVE hatası")
			select {
			case <-p.stopCh:
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}

		var job EventJob
		if err := json.Unmarshal([]byte(payload), &job); err != nil {
			log.Error().Err(err).Msg("job unmarshal hatası, atlandı")
			p.rdb.LRem(ctx, procKey, 1, payload)
			continue
		}

		if err := p.processEvent(ctx, job); err != nil {
			p.metrics.Failed.Add(1)
			job.Attempts++
			if job.Attempts < maxRetries {
				data, _ := json.Marshal(job)
				p.rdb.LPush(ctx, EventQueueKey, data)
				p.metrics.Retried.Add(1)
				log.Warn().Err(err).Int("attempt", job.Attempts).Msg("event işleme başarısız, yeniden kuyruğa alındı")
			} else {
				data, _ := json.Marshal(job)
				p.rdb.LPush(ctx, DeadLetterKey, data)
				p.metrics.DeadLetter.Add(1)
				log.Error().Err(err).Str("event_id", job.Event.ID).Msg("max retry aşıldı, dead letter'a taşındı")
			}
		} else {
			p.metrics.Processed.Add(1)
		}
		// İş sonuçlandı (başarı / retry / dead-letter): processing listesinden
		// tam bu payload'ı sil. Retry/dead durumunda kopya zaten yeni JSON ile
		// yeniden kuyruklandığı için orijinali kaldırmak güvenlidir.
		p.rdb.LRem(ctx, procKey, 1, payload)
	}
}

func (p *Pool) processEvent(ctx context.Context, job EventJob) error {

	if err := p.db.Create(&job.Event).Error; err != nil {
		return fmt.Errorf("DB kayıt hatası: %w", err)
	}

	// SSE canlı yayın: panel açık olan operatörler olayı anında görür.
	if p.publisher != nil {
		p.publisher(job.Event)
	}

	if p.search != nil {
		if err := p.search.IndexEvent(ctx, job.Event); err != nil {
			// Olay PostgreSQL'e yazıldı, kaybolmadı — yalnızca arama kopyası
			// eksik kaldı. Olayı düşürmek yerine yeniden deneme takvimine
			// alıyoruz; kayıt oradan kimliğiyle okunup tekrar indekslenir.
			p.metrics.IndexFailed.Add(1)
			p.enqueueIndexRetry(ctx, job.Event.ID)
			log.Warn().Err(err).Str("event_id", job.Event.ID).
				Msg("OpenSearch index hatası, yeniden deneme takvimine alındı")
		} else {
			p.metrics.Indexed.Add(1)
		}
	}

	if job.Event.Severity == "critical" {
		alert := models.Alert{
			EventID:  job.Event.ID,
			Severity: job.Event.Severity,
		}
		if err := p.db.Create(&alert).Error; err != nil {
			log.Error().Err(err).Msg("alert oluşturma hatası")
		} else {
			alertData, _ := json.Marshal(map[string]string{
				"alert_id": alert.ID,
				"event_id": job.Event.ID,
				"severity": job.Event.Severity,
				"type":     job.Event.Type,
			})
			p.rdb.LPush(ctx, AlertQueueKey, alertData)
		}
	}

	return nil
}

func (p *Pool) runAlertWorker(ctx context.Context) {
	for {
		select {
		case <-p.stopCh:
			return
		default:
		}

		result, err := p.rdb.BRPop(ctx, 2*time.Second, AlertQueueKey).Result()
		if err == redis.Nil {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(time.Second)
			continue
		}

		if len(result) < 2 {
			continue
		}

		var payload map[string]string
		if err := json.Unmarshal([]byte(result[1]), &payload); err != nil {
			continue
		}

		var alert models.Alert
		if err := p.db.First(&alert, "id = ?", payload["alert_id"]).Error; err != nil {
			continue
		}
		var event models.Event
		if err := p.db.First(&event, "id = ?", payload["event_id"]).Error; err != nil {
			continue
		}

		p.notifier.SendAlert(alert, event)
	}
}
