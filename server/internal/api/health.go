package api

import (
	"context"
	"net/http"
	"runtime"
	"time"

	"github.com/linuxdlp/server/internal/cache"
	"github.com/linuxdlp/server/internal/search"
	"github.com/linuxdlp/server/internal/version"
	"github.com/linuxdlp/server/internal/worker"
	"github.com/linuxdlp/server/internal/ws"
	"gorm.io/gorm"
)

type HealthHandler struct {
	db        *gorm.DB
	redis     *cache.Client
	search    *search.Client
	worker    *worker.Pool
	hub       *ws.Hub
	startTime time.Time
}

func NewHealthHandler(db *gorm.DB) *HealthHandler {
	return &HealthHandler{db: db, startTime: time.Now().UTC()}
}

func (h *HealthHandler) WithDeps(redis *cache.Client, searchClient *search.Client, w *worker.Pool, hub *ws.Hub) *HealthHandler {
	h.redis = redis
	h.search = searchClient
	h.worker = w
	h.hub = hub
	return h
}

type checkResult struct {
	Status    string `json:"status"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

func (h *HealthHandler) Health(w http.ResponseWriter, r *http.Request) {
	overall := "ok"
	checks := map[string]checkResult{}

	checks["database"] = h.checkDB(r.Context())
	if checks["database"].Status == "error" {
		overall = "unhealthy"
	}

	var activeAgents int64
	h.db.Raw("SELECT COUNT(*) FROM agents WHERE last_seen > ?",
		time.Now().Add(-5*time.Minute)).Scan(&activeAgents)

	status := http.StatusOK
	if overall != "ok" {
		status = http.StatusServiceUnavailable
	}

	writeJSON(w, status, map[string]any{
		"status":         overall,
		"version":        version.String(),
		"uptime_seconds": int64(time.Since(h.startTime).Seconds()),
		"active_agents":  activeAgents,
		"checks":         checks,
		"checked_at":     time.Now().UTC(),
	})
}

func (h *HealthHandler) Detailed(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	overall := "ok"
	degraded := false
	checks := map[string]checkResult{}

	checks["database"] = h.checkDB(ctx)
	if checks["database"].Status == "error" {
		overall = "unhealthy"
	}

	checks["redis"] = h.checkRedis(ctx)
	if checks["redis"].Status == "error" {
		overall = "unhealthy"
	}

	checks["opensearch"] = h.checkOpenSearch(ctx)
	if checks["opensearch"].Status == "error" {

		degraded = true
	}

	checks["worker_pool"] = h.checkWorkerPool(ctx)
	if checks["worker_pool"].Status == "error" {
		degraded = true
	}

	connectedAgents := 0
	if h.hub != nil {
		connectedAgents = len(h.hub.ConnectedAgents())
	}

	var totalAgents, activeAgents, blockedAgents int64
	h.db.Raw("SELECT COUNT(*) FROM agents").Scan(&totalAgents)
	h.db.Raw("SELECT COUNT(*) FROM agents WHERE last_seen > ?",
		time.Now().Add(-5*time.Minute)).Scan(&activeAgents)
	h.db.Raw("SELECT COUNT(*) FROM agents WHERE status = ?", "blocked").Scan(&blockedAgents)

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	if overall == "ok" && degraded {
		overall = "degraded"
	}

	status := http.StatusOK
	if overall == "unhealthy" {
		status = http.StatusServiceUnavailable
	}

	writeJSON(w, status, map[string]any{
		"status":         overall,
		"version":        version.String(),
		"build_commit":   version.BuildCommit,
		"uptime_seconds": int64(time.Since(h.startTime).Seconds()),
		"checks":         checks,
		"agents": map[string]any{
			"total":     totalAgents,
			"active":    activeAgents,
			"blocked":   blockedAgents,
			"connected": connectedAgents,
		},
		"runtime": map[string]any{
			"go_version":    runtime.Version(),
			"goroutines":    runtime.NumGoroutine(),
			"num_cpu":       runtime.NumCPU(),
			"heap_alloc_mb": mem.HeapAlloc / 1024 / 1024,
			"heap_sys_mb":   mem.HeapSys / 1024 / 1024,
			"gc_runs":       mem.NumGC,
		},
		"checked_at": time.Now().UTC(),
	})
}

func (h *HealthHandler) checkDB(ctx context.Context) checkResult {
	t0 := time.Now()
	sqlDB, err := h.db.DB()
	if err != nil {
		return checkResult{Status: "error", Error: err.Error()}
	}
	if err := sqlDB.PingContext(ctx); err != nil {
		return checkResult{Status: "error", Error: err.Error()}
	}
	stats := sqlDB.Stats()
	return checkResult{
		Status:    "ok",
		LatencyMs: time.Since(t0).Milliseconds(),
		Detail:    formatDBStats(stats.OpenConnections, stats.InUse, stats.Idle),
	}
}

func (h *HealthHandler) checkRedis(ctx context.Context) checkResult {
	if h.redis == nil {
		return checkResult{Status: "disabled"}
	}
	t0 := time.Now()
	if _, err := h.redis.Get(ctx, "dlp:health:ping"); err != nil && err.Error() != "redis: nil" {

		if err.Error() != "redis: nil" {
			return checkResult{Status: "error", Error: err.Error()}
		}
	}
	return checkResult{Status: "ok", LatencyMs: time.Since(t0).Milliseconds()}
}

func (h *HealthHandler) checkOpenSearch(ctx context.Context) checkResult {
	if h.search == nil {
		return checkResult{Status: "disabled"}
	}
	t0 := time.Now()
	if err := h.search.Ping(ctx); err != nil {
		return checkResult{Status: "error", Error: err.Error()}
	}
	return checkResult{Status: "ok", LatencyMs: time.Since(t0).Milliseconds()}
}

func (h *HealthHandler) checkWorkerPool(ctx context.Context) checkResult {
	if h.worker == nil {
		return checkResult{Status: "disabled"}
	}
	depth, err := h.worker.QueueDepth(ctx)
	if err != nil {
		return checkResult{Status: "error", Error: err.Error()}
	}
	dead, _ := h.worker.DeadLetterDepth(ctx)
	res := checkResult{
		Status: "ok",
		Detail: formatQueueDepth(depth) + " " + formatOne("dead", dead),
	}

	if depth > 10000 {
		res.Status = "error"
		res.Error = "queue backlog too large"
	}
	return res
}

func formatDBStats(open, inUse, idle int) string {
	return formatThree("conns", open, "in_use", inUse, "idle", idle)
}

func formatQueueDepth(depth int64) string {
	return formatOne("depth", depth)
}

func formatOne(k string, v int64) string {
	return k + "=" + itoa(v)
}

func formatThree(k1 string, v1 int, k2 string, v2 int, k3 string, v3 int) string {
	return k1 + "=" + itoa(int64(v1)) + " " + k2 + "=" + itoa(int64(v2)) + " " + k3 + "=" + itoa(int64(v3))
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
