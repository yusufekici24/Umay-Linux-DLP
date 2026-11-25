package api

import (
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/linuxdlp/server/internal/version"
	"github.com/linuxdlp/server/internal/worker"
	"github.com/linuxdlp/server/internal/ws"
	"gorm.io/gorm"
)

// MetricsHandler Prometheus text exposition format'ında metrik sunar.
// Harici bağımlılık yok — format elle üretilir (stabil ve bağımlılıksız).
type MetricsHandler struct {
	db      *gorm.DB
	worker  *worker.Pool
	hub     *ws.Hub
	started time.Time
}

func NewMetricsHandler(db *gorm.DB, wp *worker.Pool, hub *ws.Hub) *MetricsHandler {
	return &MetricsHandler{db: db, worker: wp, hub: hub, started: time.Now()}
}

func (h *MetricsHandler) Serve(w http.ResponseWriter, r *http.Request) {
	var totalAgents, activeAgents, blockedAgents, totalEvents, openAlerts int64
	h.db.Raw("SELECT COUNT(*) FROM agents").Scan(&totalAgents)
	h.db.Raw("SELECT COUNT(*) FROM agents WHERE last_seen > ?", time.Now().Add(-5*time.Minute)).Scan(&activeAgents)
	h.db.Raw("SELECT COUNT(*) FROM agents WHERE status = ?", "blocked").Scan(&blockedAgents)
	h.db.Raw("SELECT COUNT(*) FROM events").Scan(&totalEvents)
	h.db.Raw("SELECT COUNT(*) FROM alerts WHERE status = 'open' OR acknowledged = false").Scan(&openAlerts)

	var criticalLast24h int64
	h.db.Raw("SELECT COUNT(*) FROM events WHERE severity = 'critical' AND timestamp > ?",
		time.Now().Add(-24*time.Hour)).Scan(&criticalLast24h)

	var queueDepth, deadDepth int64
	if h.worker != nil {
		queueDepth, _ = h.worker.QueueDepth(r.Context())
		deadDepth, _ = h.worker.DeadLetterDepth(r.Context())
	}
	connected := 0
	if h.hub != nil {
		connected = len(h.hub.ConnectedAgents())
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	m := &metricWriter{w: w}
	m.help("linuxdlp_build_info", "Sürüm bilgisi (label ile)", "gauge")
	fmt.Fprintf(w, "linuxdlp_build_info{version=%q} 1\n", version.String())

	m.gauge("linuxdlp_uptime_seconds", "Sunucu çalışma süresi", float64(time.Since(h.started).Seconds()))

	m.gauge("linuxdlp_agents_total", "Kayıtlı ajan sayısı", float64(totalAgents))
	m.gauge("linuxdlp_agents_active", "Son 5 dk içinde görülen ajanlar", float64(activeAgents))
	m.gauge("linuxdlp_agents_blocked", "Engellenmiş ajanlar", float64(blockedAgents))
	m.gauge("linuxdlp_agents_connected", "WebSocket bağlı ajanlar", float64(connected))

	m.gauge("linuxdlp_events_total", "Toplam kaydedilmiş olay", float64(totalEvents))
	m.gauge("linuxdlp_events_critical_24h", "Son 24 saatteki kritik olaylar", float64(criticalLast24h))
	m.gauge("linuxdlp_alerts_open", "Açık/onaylanmamış alarmlar", float64(openAlerts))

	m.gauge("linuxdlp_queue_depth", "Bekleyen olay kuyruğu derinliği", float64(queueDepth))
	m.gauge("linuxdlp_dead_letter_depth", "İşlenemeyen olay (dead-letter) sayısı", float64(deadDepth))

	if h.worker != nil {
		wm := h.worker.Metrics()
		m.counter("linuxdlp_events_processed_total", "İşlenen olay sayacı", float64(wm.Processed.Load()))
		m.counter("linuxdlp_events_failed_total", "İşleme hatası sayacı", float64(wm.Failed.Load()))
		m.counter("linuxdlp_events_retried_total", "Yeniden kuyruğa alma sayacı", float64(wm.Retried.Load()))
		m.counter("linuxdlp_events_deadletter_total", "Dead-letter'a taşınma sayacı", float64(wm.DeadLetter.Load()))
		m.counter("linuxdlp_events_requeue_failed_total", "Retry/dead-letter yazımı başarısız olup processing'de kalan iş sayacı", float64(wm.RequeueFailed.Load()))
		m.counter("linuxdlp_alerts_retried_total", "Bildirimi başarısız olup yeniden denenecek alarm sayacı", float64(wm.AlertRetried.Load()))
		m.counter("linuxdlp_alerts_deadletter_total", "Bildirim denemeleri tükenen alarm sayacı", float64(wm.AlertDeadLetter.Load()))
		m.counter("linuxdlp_events_indexed_total", "OpenSearch'e indekslenen olay sayacı", float64(wm.Indexed.Load()))
		m.counter("linuxdlp_events_index_failed_total", "İlk denemede indekslenemeyen olay sayacı", float64(wm.IndexFailed.Load()))
		m.counter("linuxdlp_events_index_retried_total", "İndeksleme yeniden deneme takvimine alınan olay sayacı", float64(wm.IndexRetried.Load()))
		m.counter("linuxdlp_events_index_recovered_total", "Yeniden denemede indekslenen olay sayacı", float64(wm.IndexRecovered.Load()))
		m.counter("linuxdlp_events_index_dead_total", "Tüm denemelere rağmen indekslenemeyen olay sayacı", float64(wm.IndexDeadLetter.Load()))
		m.counter("linuxdlp_events_index_dropped_total", "Yeniden denemeden önce saklama süresi dolup silinmiş olay sayacı", float64(wm.IndexDropped.Load()))

		if retryDepth, err := h.worker.IndexRetryDepth(r.Context()); err == nil {
			m.gauge("linuxdlp_index_retry_depth", "Bekleyen indeksleme yeniden denemesi", float64(retryDepth))
		}
		if deadDepth, err := h.worker.IndexDeadDepth(r.Context()); err == nil {
			m.gauge("linuxdlp_index_dead_depth", "Kalıcı olarak indekslenemeyen olay", float64(deadDepth))
		}
	}

	m.gauge("linuxdlp_goroutines", "Aktif goroutine sayısı", float64(runtime.NumGoroutine()))
	m.gauge("linuxdlp_heap_alloc_bytes", "Ayrılmış heap belleği", float64(mem.HeapAlloc))
}

type metricWriter struct{ w http.ResponseWriter }

func (m *metricWriter) help(name, help, typ string) {
	fmt.Fprintf(m.w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func (m *metricWriter) gauge(name, help string, v float64) {
	m.help(name, help, "gauge")
	fmt.Fprintf(m.w, "%s %g\n", name, v)
}

func (m *metricWriter) counter(name, help string, v float64) {
	m.help(name, help, "counter")
	fmt.Fprintf(m.w, "%s %g\n", name, v)
}
