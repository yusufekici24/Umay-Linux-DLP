package worker

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/search"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// Veri saklama (retention) süpürücüsü: app_settings'teki
// event_retention_days / alert_retention_days değerlerini uygular
// (ISO 27001 A.5.33 — saklama ve imha). Ayarlar panelden değiştirilince
// bir sonraki turda yeni değer okunur; sunucu yeniden başlatma gerekmez.
const (
	retentionSweepInterval = 12 * time.Hour
	retentionFirstDelay    = 2 * time.Minute
	retentionBatchSize     = 5000
	// Hatalı girilen 0/negatif değerin tüm veriyi silmesine karşı alt sınır.
	retentionMinDays     = 7
	retentionDefaultDays = 365
)

type RetentionWorker struct {
	db     *gorm.DB
	search *search.Client
}

func NewRetentionWorker(db *gorm.DB) *RetentionWorker {
	return &RetentionWorker{db: db}
}

// WithSearch saklama süresinin OpenSearch indeksine de uygulanmasını sağlar.
// Bağlanmazsa süpürme yalnızca PostgreSQL'i temizler ve indeks büyümeye
// devam eder (silinmiş olaylar Arama ekranından erişilebilir kalır).
func (w *RetentionWorker) WithSearch(c *search.Client) *RetentionWorker {
	w.search = c
	return w
}

func (w *RetentionWorker) Start(ctx context.Context) {
	go w.run(ctx)
}

func (w *RetentionWorker) run(ctx context.Context) {
	log.Info().Dur("interval", retentionSweepInterval).Msg("veri saklama süpürücüsü başlatıldı")
	timer := time.NewTimer(retentionFirstDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		w.Sweep(ctx)
		timer.Reset(retentionSweepInterval)
	}
}

// Sweep süresi dolan alarm ve olayları batch'ler hâlinde siler.
// Alarmlar event'e FK ile bağlı olduğundan önce alarmlar temizlenir.
func (w *RetentionWorker) Sweep(ctx context.Context) {
	eventDays := w.retentionDays("event_retention_days")
	alertDays := w.retentionDays("alert_retention_days")
	now := time.Now().UTC()
	eventCutoff := now.AddDate(0, 0, -eventDays)
	alertCutoff := now.AddDate(0, 0, -alertDays)

	alertsDeleted := w.batchDelete(ctx,
		`DELETE FROM alerts WHERE id IN (SELECT id FROM alerts WHERE created_at < ? LIMIT ?)`,
		alertCutoff)
	alertsDeleted += w.batchDelete(ctx,
		`DELETE FROM alerts WHERE id IN (
			SELECT a.id FROM alerts a JOIN events e ON e.id = a.event_id
			WHERE e.timestamp < ? LIMIT ?)`,
		eventCutoff)
	eventsDeleted := w.batchDelete(ctx,
		`DELETE FROM events WHERE id IN (SELECT id FROM events WHERE timestamp < ? LIMIT ?)`,
		eventCutoff)

	// Aynı kesim tarihini arama indeksine de uygula. PostgreSQL'de silinen
	// olay indekste kalırsa imha edilmiş sayılan veriye arama üzerinden
	// erişim sürer (ISO 27001 A.5.33) ve shard gereksiz şişer.
	indexDeleted, indexErr := w.sweepIndex(ctx, eventCutoff)

	if alertsDeleted == 0 && eventsDeleted == 0 && indexDeleted == 0 {
		return
	}

	detail := fmt.Sprintf("events=%d (>%d gün) alerts=%d (>%d gün) index=%d",
		eventsDeleted, eventDays, alertsDeleted, alertDays, indexDeleted)
	if indexErr != nil {
		detail += " index_hata=" + indexErr.Error()
	}
	w.db.WithContext(ctx).Create(&models.AuditLog{
		ActorType: "system",
		ActorID:   "retention-worker",
		Action:    "retention_sweep",
		Resource:  "events",
		Details:   detail,
		Timestamp: now,
	})
	log.Info().
		Int64("events_deleted", eventsDeleted).
		Int64("alerts_deleted", alertsDeleted).
		Int64("index_docs_deleted", indexDeleted).
		Int("event_retention_days", eventDays).
		Int("alert_retention_days", alertDays).
		Msg("saklama süresi dolan kayıtlar silindi")
}

// sweepIndex OpenSearch indeksinden süresi dolan belgeleri siler. Hata
// süpürmeyi durdurmaz: PostgreSQL temizliği zaten yapılmıştır, indeks bir
// sonraki turda tekrar denenir (silme idempotenttir).
func (w *RetentionWorker) sweepIndex(ctx context.Context, cutoff time.Time) (int64, error) {
	if w.search == nil {
		return 0, nil
	}
	deleted, err := w.search.DeleteOlderThan(ctx, cutoff)
	if err != nil {
		log.Error().Err(err).Time("cutoff", cutoff).
			Msg("arama indeksinde saklama temizliği başarısız; bir sonraki turda tekrar denenecek")
	}
	return deleted, err
}

func (w *RetentionWorker) batchDelete(ctx context.Context, sql string, cutoff time.Time) int64 {
	var total int64
	for {
		if ctx.Err() != nil {
			return total
		}
		res := w.db.WithContext(ctx).Exec(sql, cutoff, retentionBatchSize)
		if res.Error != nil {
			log.Error().Err(res.Error).Msg("retention silme hatası")
			return total
		}
		total += res.RowsAffected
		if res.RowsAffected < retentionBatchSize {
			return total
		}
	}
}

func (w *RetentionWorker) retentionDays(key string) int {
	var s models.AppSetting
	if err := w.db.Where("key = ?", key).First(&s).Error; err != nil {
		return retentionDefaultDays
	}
	return clampRetentionDays(s.Value)
}

func clampRetentionDays(raw string) int {
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return retentionDefaultDays
	}
	if n < retentionMinDays {
		return retentionMinDays
	}
	return n
}
