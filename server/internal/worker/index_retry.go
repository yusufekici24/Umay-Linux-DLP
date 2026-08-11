package worker

import (
	"context"
	"strconv"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog/log"
)

// OpenSearch indeksleme yeniden deneme akışı.
//
// Olay önce PostgreSQL'e (kaynak doğruluk) yazılır, ardından OpenSearch'e
// indekslenir. İndeksleme hatası olayı DÜŞÜRMEZ ama arama kopyasını eksik
// bırakır. Eskiden bu hata yalnızca loglanıyordu; artık olay kimliği bir
// yeniden deneme takvimine alınır ve üstel geri çekilmeyle tekrar denenir.
//
// Neden kuyruğa olayın kendisi değil de kimliği yazılıyor: olayın aslı zaten
// PostgreSQL'de duruyor. Yeniden denemede kayıt oradan okunur — böylece
// yeniden deneme sunucu yeniden başlasa da çalışır, Redis'te olay gövdesi
// çoğaltılmaz ve saklama süresi dolup silinmiş bir olay yanlışlıkla
// indekslenmez.
const (
	// IndexRetryKey ZSET: member = event_id, score = tekrar denenecek unix zaman.
	IndexRetryKey = "dlp:events:index:retry"
	// IndexAttemptsKey HASH: event_id -> o ana kadarki deneme sayısı.
	IndexAttemptsKey = "dlp:events:index:attempts"
	// IndexDeadKey LIST: tüm denemeler tükendiği hâlde indekslenemeyen olaylar.
	IndexDeadKey = "dlp:events:index:dead"

	maxIndexRetries    = 6
	indexRetryTick     = 10 * time.Second
	indexRetryBatch    = 200
	indexRetryBaseWait = 30 * time.Second
	indexRetryMaxWait  = 30 * time.Minute
)

// indexRetryDelay üstel geri çekilme: 30sn, 1dk, 2dk, 4dk, 8dk, 16dk (üst sınır
// 30dk). OpenSearch geçici olarak kapalıysa kümeyi 10 saniyede bir dövmek yerine
// aralık açılır.
func indexRetryDelay(attempts int64) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	d := indexRetryBaseWait
	for i := int64(1); i < attempts; i++ {
		d *= 2
		if d >= indexRetryMaxWait {
			return indexRetryMaxWait
		}
	}
	return d
}

// enqueueIndexRetry olayı yeniden deneme takvimine alır. Deneme sayacı Redis'te
// tutulur; üst sınır aşılırsa olay index dead-letter listesine taşınır.
func (p *Pool) enqueueIndexRetry(ctx context.Context, eventID string) {
	attempts, err := p.rdb.HIncrBy(ctx, IndexAttemptsKey, eventID, 1).Result()
	if err != nil {
		log.Error().Err(err).Str("event_id", eventID).
			Msg("indeksleme yeniden deneme sayacı yazılamadı")
		return
	}
	if attempts >= maxIndexRetries {
		p.moveIndexToDead(ctx, eventID)
		return
	}
	due := time.Now().Add(indexRetryDelay(attempts)).Unix()
	if err := p.rdb.ZAdd(ctx, IndexRetryKey, redis.Z{Score: float64(due), Member: eventID}).Err(); err != nil {
		log.Error().Err(err).Str("event_id", eventID).
			Msg("indeksleme yeniden denemesi takvime alınamadı")
		return
	}
	p.metrics.IndexRetried.Add(1)
}

func (p *Pool) moveIndexToDead(ctx context.Context, eventID string) {
	pipe := p.rdb.TxPipeline()
	pipe.ZRem(ctx, IndexRetryKey, eventID)
	pipe.HDel(ctx, IndexAttemptsKey, eventID)
	pipe.LPush(ctx, IndexDeadKey, eventID)
	if _, err := pipe.Exec(ctx); err != nil {
		log.Error().Err(err).Str("event_id", eventID).Msg("index dead-letter yazılamadı")
		return
	}
	p.metrics.IndexDeadLetter.Add(1)
	log.Error().Str("event_id", eventID).Int("attempts", maxIndexRetries).
		Msg("olay tüm denemelere rağmen indekslenemedi; arama kopyası eksik kalacak")
}

func (p *Pool) clearIndexRetry(ctx context.Context, eventID string) {
	pipe := p.rdb.TxPipeline()
	pipe.ZRem(ctx, IndexRetryKey, eventID)
	pipe.HDel(ctx, IndexAttemptsKey, eventID)
	if _, err := pipe.Exec(ctx); err != nil {
		log.Warn().Err(err).Str("event_id", eventID).Msg("indeksleme yeniden deneme kaydı temizlenemedi")
	}
}

// runIndexRetryWorker zamanı gelen yeniden denemeleri periyodik olarak işler.
// Tek goroutine yeterlidir: hacim, ana olay hattının yalnızca hata payı kadardır.
func (p *Pool) runIndexRetryWorker(ctx context.Context) {
	t := time.NewTicker(indexRetryTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.stopCh:
			return
		case <-t.C:
			p.drainIndexRetries(ctx)
		}
	}
}

func (p *Pool) drainIndexRetries(ctx context.Context) {
	if p.search == nil {
		return
	}
	ids, err := p.rdb.ZRangeByScore(ctx, IndexRetryKey, &redis.ZRangeBy{
		Min:    "0",
		Max:    strconv.FormatInt(time.Now().Unix(), 10),
		Offset: 0,
		Count:  indexRetryBatch,
	}).Result()
	if err != nil || len(ids) == 0 {
		if err != nil && err != redis.Nil {
			log.Warn().Err(err).Msg("indeksleme yeniden deneme takvimi okunamadı")
		}
		return
	}

	recovered, dropped := 0, 0
	for _, id := range ids {
		select {
		case <-ctx.Done():
			return
		case <-p.stopCh:
			return
		default:
		}

		var event models.Event
		if err := p.db.WithContext(ctx).First(&event, "id = ?", id).Error; err != nil {
			// Olay artık yok (saklama süresi doldu veya elle silindi):
			// yeniden indekslemek yanlış olur, kaydı düşür.
			p.clearIndexRetry(ctx, id)
			p.metrics.IndexDropped.Add(1)
			dropped++
			continue
		}

		if err := p.search.IndexEvent(ctx, event); err != nil {
			p.enqueueIndexRetry(ctx, id)
			continue
		}
		p.clearIndexRetry(ctx, id)
		p.metrics.Indexed.Add(1)
		p.metrics.IndexRecovered.Add(1)
		recovered++
	}

	if recovered > 0 || dropped > 0 {
		log.Info().Int("recovered", recovered).Int("dropped", dropped).
			Msg("gecikmiş indeksleme denemeleri işlendi")
	}
}

// IndexRetryDepth bekleyen yeniden deneme sayısı (panelde gösterilir).
func (p *Pool) IndexRetryDepth(ctx context.Context) (int64, error) {
	return p.rdb.ZCard(ctx, IndexRetryKey).Result()
}

// IndexDeadDepth kalıcı olarak indekslenemeyen olay sayısı.
func (p *Pool) IndexDeadDepth(ctx context.Context) (int64, error) {
	return p.rdb.LLen(ctx, IndexDeadKey).Result()
}

// RequeueIndexDeadLetters index dead-letter'daki olayları deneme sayacı
// sıfırlanmış hâlde yeniden takvime alır (örn. OpenSearch kesintisi
// giderildikten sonra operatör tetikler).
func (p *Pool) RequeueIndexDeadLetters(ctx context.Context, max int) (int, error) {
	moved := 0
	for moved < max {
		id, err := p.rdb.RPop(ctx, IndexDeadKey).Result()
		if err == redis.Nil {
			break
		}
		if err != nil {
			return moved, err
		}
		pipe := p.rdb.TxPipeline()
		pipe.HSet(ctx, IndexAttemptsKey, id, 0)
		pipe.ZAdd(ctx, IndexRetryKey, redis.Z{Score: float64(time.Now().Unix()), Member: id})
		if _, err := pipe.Exec(ctx); err != nil {
			return moved, err
		}
		moved++
	}
	return moved, nil
}
