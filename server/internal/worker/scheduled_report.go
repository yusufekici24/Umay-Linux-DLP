package worker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/notify"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// Zamanlanmış rapor worker'ı: app_settings'teki scheduled_report_* ayarlarına
// göre periyodik özet raporu e-posta ile gönderir. Ayarlar:
//   scheduled_report_enabled   = true|false
//   scheduled_report_frequency = daily|weekly
//   scheduled_report_hour      = 0-23 (UTC gönderim saati)
//   scheduled_report_recipients= virgüllü e-posta listesi (boşsa alert alıcıları)
type ScheduledReportWorker struct {
	db       *gorm.DB
	notifier *notify.Notifier
}

func NewScheduledReportWorker(db *gorm.DB, notifier *notify.Notifier) *ScheduledReportWorker {
	return &ScheduledReportWorker{db: db, notifier: notifier}
}

func (w *ScheduledReportWorker) Start(ctx context.Context) {
	go w.run(ctx)
}

func (w *ScheduledReportWorker) run(ctx context.Context) {
	log.Info().Msg("zamanlanmış rapor worker'ı başlatıldı")
	// Saat başlarına hizala: her turda o saatte gönderim gerekip gerekmediğine bakar.
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	lastSentDay := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if key := w.maybeSend(lastSentDay); key != "" {
				lastSentDay = key
			}
		}
	}
}

// maybeSend gönderim koşulları sağlanıyorsa raporu gönderir ve gönderim
// anahtarını (tarih) döndürür; aksi halde boş döner.
func (w *ScheduledReportWorker) maybeSend(lastSentDay string) string {
	if w.setting("scheduled_report_enabled") != "true" {
		return ""
	}
	now := time.Now().UTC()

	hour := 8
	fmt.Sscanf(w.setting("scheduled_report_hour"), "%d", &hour)
	if now.Hour() != hour {
		return ""
	}

	freq := w.setting("scheduled_report_frequency")
	if freq == "" {
		freq = "daily"
	}
	// weekly → yalnızca Pazartesi.
	if freq == "weekly" && now.Weekday() != time.Monday {
		return ""
	}

	dayKey := now.Format("2006-01-02")
	if dayKey == lastSentDay {
		return "" // bugün zaten gönderildi
	}

	subject, body := w.buildReport(freq, now)
	recipients := splitTrim(w.setting("scheduled_report_recipients"))

	var err error
	if len(recipients) > 0 {
		err = w.notifier.SendEmailToRecipients(recipients, subject, body)
	} else {
		err = w.notifier.SendEmailDynamic(subject, body)
	}
	if err != nil {
		log.Error().Err(err).Msg("zamanlanmış rapor gönderilemedi")
		return ""
	}
	w.db.Create(&models.AuditLog{
		ActorType: "system", ActorID: "scheduled-report", Action: "scheduled_report_sent",
		Resource: "report", Details: freq + " rapor gönderildi", Timestamp: now,
	})
	log.Info().Str("frequency", freq).Msg("zamanlanmış rapor gönderildi")
	return dayKey
}

// buildReport dönem özetini (olay/alarm/kritik/en aktif ajanlar) metin olarak üretir.
func (w *ScheduledReportWorker) buildReport(freq string, now time.Time) (string, string) {
	window := 24 * time.Hour
	label := "Günlük"
	if freq == "weekly" {
		window = 7 * 24 * time.Hour
		label = "Haftalık"
	}
	from := now.Add(-window)

	var totalEvents, criticalEvents, openAlerts, blockedActions int64
	w.db.Model(&models.Event{}).Where("timestamp >= ?", from).Count(&totalEvents)
	w.db.Model(&models.Event{}).Where("timestamp >= ? AND severity = 'critical'", from).Count(&criticalEvents)
	w.db.Model(&models.Alert{}).Where("created_at >= ? AND (status = 'open' OR acknowledged = false)", from).Count(&openAlerts)
	w.db.Model(&models.Event{}).Where("timestamp >= ? AND details->>'action_taken' = 'block'", from).Count(&blockedActions)

	type typeRow struct {
		Type  string
		Count int64
	}
	var topTypes []typeRow
	w.db.Model(&models.Event{}).
		Select("type, count(*) as count").
		Where("timestamp >= ?", from).
		Group("type").Order("count DESC").Limit(5).Scan(&topTypes)

	var b strings.Builder
	fmt.Fprintf(&b, "LinuxDLP %s Güvenlik Özeti\r\n", label)
	fmt.Fprintf(&b, "Dönem: %s – %s (UTC)\r\n\r\n", from.Format("2006-01-02 15:04"), now.Format("2006-01-02 15:04"))
	fmt.Fprintf(&b, "Toplam olay        : %d\r\n", totalEvents)
	fmt.Fprintf(&b, "Kritik olay        : %d\r\n", criticalEvents)
	fmt.Fprintf(&b, "Açık alarm         : %d\r\n", openAlerts)
	fmt.Fprintf(&b, "Engellenen işlem   : %d\r\n\r\n", blockedActions)

	if len(topTypes) > 0 {
		b.WriteString("En sık olay tipleri:\r\n")
		for _, t := range topTypes {
			fmt.Fprintf(&b, "  - %s: %d\r\n", strings.ReplaceAll(t.Type, "_", " "), t.Count)
		}
	}
	b.WriteString("\r\nBu otomatik bir rapordur. Ayrıntılar için LinuxDLP panelini ziyaret edin.\r\n")

	subject := fmt.Sprintf("[LinuxDLP] %s Güvenlik Özeti — %s", label, now.Format("2006-01-02"))
	return subject, b.String()
}

func (w *ScheduledReportWorker) setting(key string) string {
	var s models.AppSetting
	if err := w.db.Where("key = ?", key).First(&s).Error; err != nil {
		return ""
	}
	return s.Value
}

func splitTrim(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
