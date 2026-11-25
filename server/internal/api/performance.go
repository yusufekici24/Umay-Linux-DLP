package api

import (
	"context"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/search"
	"github.com/linuxdlp/server/internal/telemetry"
	"github.com/linuxdlp/server/internal/worker"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// PerformanceHandler yönetim panelindeki "Performans" ekranını besler.
//
// Amaç yalnızca sayı göstermek değil; operatörün "OpenSearch ne kadar yoğun?",
// "shard'lar doldu mu?", "Filebeat gerekli mi?" gibi kapasite ve mimari
// sorularına sayıya dayalı cevap verebilmesi. Bu yüzden yanıtta ham metriklerin
// yanında bir de kural motorunun ürettiği DEĞERLENDİRME listesi vardır.
//
// Maliyet notu: OpenSearch küme sorguları istek başına değil, arka plandaki
// örnekleyici turunda yapılır; bu uç örnekleyicinin son görüntüsünü okur.
type PerformanceHandler struct {
	db      *gorm.DB
	rdb     *redis.Client
	pool    *worker.Pool
	search  *search.Client
	sampler *telemetry.Sampler
	workers int
	started time.Time
}

func NewPerformanceHandler(db *gorm.DB, rdb *redis.Client, pool *worker.Pool, sc *search.Client, s *telemetry.Sampler, workers int) *PerformanceHandler {
	return &PerformanceHandler{
		db: db, rdb: rdb, pool: pool, search: sc, sampler: s,
		workers: workers, started: time.Now().UTC(),
	}
}

// --- Yanıt tipleri ---

type assessment struct {
	ID      string `json:"id"`
	Level   string `json:"level"` // ok | info | warn | critical
	Area    string `json:"area"`  // pipeline | opensearch | postgres | redis | mimari
	Title   string `json:"title"`
	Finding string `json:"finding"`
	Action  string `json:"action"`
	Metric  string `json:"metric,omitempty"`
}

type ingestStats struct {
	Events5m      int64   `json:"events_5m"`
	Events1h      int64   `json:"events_1h"`
	Events24h     int64   `json:"events_24h"`
	EPS5m         float64 `json:"eps_5m"`
	EPS1h         float64 `json:"eps_1h"`
	EPS24h        float64 `json:"eps_24h"`
	PerAgentDay   float64 `json:"events_per_agent_day"`
	ActiveAgents  int64   `json:"active_agents"`
	OldestEventAt *string `json:"oldest_event_at,omitempty"`
}

type pipelineStats struct {
	Workers          int     `json:"workers"`
	QueueDepth       int64   `json:"queue_depth"`
	DeadLetter       int64   `json:"dead_letter"`
	ProcessedTotal   int64   `json:"processed_total"`
	FailedTotal      int64   `json:"failed_total"`
	RetriedTotal     int64   `json:"retried_total"`
	DeadLetterTotal  int64   `json:"dead_letter_total"`
	IndexedTotal     int64   `json:"indexed_total"`
	IndexFailedTotal int64   `json:"index_failed_total"`
	IndexRetried     int64   `json:"index_retried_total"`
	IndexRecovered   int64   `json:"index_recovered_total"`
	IndexDeadTotal   int64   `json:"index_dead_total"`
	IndexDropped     int64   `json:"index_dropped_total"`
	IndexRetryDepth  int64   `json:"index_retry_depth"`
	IndexDeadDepth   int64   `json:"index_dead_depth"`
	ThroughputNow    float64 `json:"throughput_now"`
	ThroughputAvg1h  float64 `json:"throughput_avg_1h"`
	ThroughputPeak1h float64 `json:"throughput_peak_1h"`
	QueueSlopePerSec float64 `json:"queue_slope_per_sec"`
	BacklogETASec    float64 `json:"backlog_eta_sec"`
	UptimeSeconds    int64   `json:"uptime_seconds"`
}

type driftStats struct {
	PGEvents     int64   `json:"pg_events"`
	PGExact      bool    `json:"pg_exact"`
	OSDocs       int64   `json:"os_docs"`
	Delta        int64   `json:"delta"` // os_docs - pg_events
	MissingInOS  int64   `json:"missing_in_os"`
	StaleInOS    int64   `json:"stale_in_os"`
	CoveragePct  float64 `json:"coverage_pct"`
	RetentionDay int     `json:"retention_days"`
}

type openSearchSection struct {
	Enabled     bool                 `json:"enabled"`
	Reachable   bool                 `json:"reachable"`
	Error       string               `json:"error,omitempty"`
	SampledAt   *time.Time           `json:"sampled_at,omitempty"`
	IndexName   string               `json:"index_name"`
	Cluster     search.ClusterHealth `json:"cluster"`
	Index       search.IndexInfo     `json:"index"`
	Shard       search.ShardCapacity `json:"shard"`
	Nodes       []search.NodeStat    `json:"nodes"`
	IndexPerSec float64              `json:"index_per_sec"`
	IndexLatMs  float64              `json:"index_latency_ms"`
	QueryPerSec float64              `json:"query_per_sec"`
	QueryLatMs  float64              `json:"query_latency_ms"`
	PeakIndex1h float64              `json:"index_peak_1h"`
	LoadLevel   string               `json:"load_level"` // bosta | dusuk | orta | yuksek | kritik
	DaysToFull  float64              `json:"days_to_shard_full"`
	Drift       driftStats           `json:"drift"`
	Limits      shardLimits          `json:"limits"`
}

type shardLimits struct {
	ShardSizeSoftLimitBytes int64   `json:"shard_size_soft_limit_bytes"`
	ShardDocLimit           int64   `json:"shard_doc_limit"`
	WatermarkHigh           float64 `json:"watermark_high"`
	WatermarkFlood          float64 `json:"watermark_flood"`
}

type postgresStats struct {
	DatabaseBytes  int64   `json:"database_bytes"`
	EventsBytes    int64   `json:"events_bytes"`
	AlertsBytes    int64   `json:"alerts_bytes"`
	EventsRows     int64   `json:"events_rows"`
	EventsExact    bool    `json:"events_rows_exact"`
	AlertsRows     int64   `json:"alerts_rows"`
	CacheHitPct    float64 `json:"cache_hit_pct"`
	Connections    int64   `json:"connections"`
	MaxConnections int64   `json:"max_connections"`
	PoolOpen       int     `json:"pool_open"`
	PoolInUse      int     `json:"pool_in_use"`
	PoolIdle       int     `json:"pool_idle"`
	PoolWaitCount  int64   `json:"pool_wait_count"`
	BytesPerEvent  int64   `json:"bytes_per_event"`
}

type redisStats struct {
	Available       bool    `json:"available"`
	UsedMemoryBytes int64   `json:"used_memory_bytes"`
	MaxMemoryBytes  int64   `json:"max_memory_bytes"`
	FragRatio       float64 `json:"fragmentation_ratio"`
	ConnectedClient int64   `json:"connected_clients"`
	OpsPerSec       int64   `json:"ops_per_sec"`
	KeyspaceHits    int64   `json:"keyspace_hits"`
	KeyspaceMisses  int64   `json:"keyspace_misses"`
	HitRatePct      float64 `json:"hit_rate_pct"`
	EvictedKeys     int64   `json:"evicted_keys"`
	BlockedClients  int64   `json:"blocked_clients"`
	// MaxMemoryPolicy kuyruk barındıran Redis'te kritiktir: noeviction dışında
	// bir politika, bellek dolduğunda işlenmemiş olay kuyruğunu silebilir.
	// CONFIG komutu kapalıysa boş kalır.
	MaxMemoryPolicy string `json:"maxmemory_policy,omitempty"`
}

type performanceReport struct {
	GeneratedAt      time.Time          `json:"generated_at"`
	Verdict          string             `json:"verdict"`
	SampleIntervalS  int                `json:"sample_interval_seconds"`
	HistorySpanS     int                `json:"history_span_seconds"`
	Ingest           ingestStats        `json:"ingest"`
	Pipeline         pipelineStats      `json:"pipeline"`
	OpenSearch       openSearchSection  `json:"opensearch"`
	Postgres         postgresStats      `json:"postgres"`
	Redis            redisStats         `json:"redis"`
	ServerGoroutines int                `json:"server_goroutines"`
	History          []telemetry.Sample `json:"history"`
	Assessments      []assessment       `json:"assessments"`
}

// Report GET /api/v1/performance
func (h *PerformanceHandler) Report(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	rep := performanceReport{
		GeneratedAt:      time.Now().UTC(),
		ServerGoroutines: runtime.NumGoroutine(),
	}
	if h.sampler != nil {
		rep.SampleIntervalS = int(h.sampler.Interval().Seconds())
		rep.History = h.sampler.Window(time.Hour)
		if n := len(rep.History); n > 1 {
			rep.HistorySpanS = int(rep.History[n-1].T.Sub(rep.History[0].T).Seconds())
		}
	}

	rep.Ingest = h.ingest(ctx)
	rep.Pipeline = h.pipeline(ctx, rep.History)
	rep.Postgres = h.postgres(ctx)
	rep.Redis = h.redisStats(ctx)
	rep.OpenSearch = h.openSearch(ctx, rep.History, rep.Postgres, rep.Ingest)

	rep.Assessments = h.assess(rep)
	rep.Verdict = worstLevel(rep.Assessments)

	writeJSON(w, http.StatusOK, rep)
}

// --- Bölüm toplayıcıları ---

func (h *PerformanceHandler) ingest(ctx context.Context) ingestStats {
	var s ingestStats
	db := h.db.WithContext(ctx)
	now := time.Now().UTC()

	// timestamp sütunu indeksli — zaman pencereli sayımlar bu sütundan.
	db.Raw("SELECT COUNT(*) FROM events WHERE timestamp > ?", now.Add(-5*time.Minute)).Scan(&s.Events5m)
	db.Raw("SELECT COUNT(*) FROM events WHERE timestamp > ?", now.Add(-time.Hour)).Scan(&s.Events1h)
	db.Raw("SELECT COUNT(*) FROM events WHERE timestamp > ?", now.Add(-24*time.Hour)).Scan(&s.Events24h)
	db.Raw("SELECT COUNT(*) FROM agents WHERE last_seen > ?", now.Add(-5*time.Minute)).Scan(&s.ActiveAgents)

	s.EPS5m = float64(s.Events5m) / (5 * 60)
	s.EPS1h = float64(s.Events1h) / 3600
	s.EPS24h = float64(s.Events24h) / 86400
	if s.ActiveAgents > 0 {
		s.PerAgentDay = float64(s.Events24h) / float64(s.ActiveAgents)
	}

	var oldest *time.Time
	db.Raw("SELECT MIN(timestamp) FROM events").Scan(&oldest)
	if oldest != nil && !oldest.IsZero() {
		v := oldest.UTC().Format(time.RFC3339)
		s.OldestEventAt = &v
	}
	return s
}

func (h *PerformanceHandler) pipeline(ctx context.Context, hist []telemetry.Sample) pipelineStats {
	p := pipelineStats{
		Workers:       h.workers,
		UptimeSeconds: int64(time.Since(h.started).Seconds()),
	}
	if h.pool == nil {
		return p
	}
	if d, err := h.pool.QueueDepth(ctx); err == nil {
		p.QueueDepth = d
	}
	if d, err := h.pool.DeadLetterDepth(ctx); err == nil {
		p.DeadLetter = d
	}
	m := h.pool.Metrics()
	p.ProcessedTotal = m.Processed.Load()
	p.FailedTotal = m.Failed.Load()
	p.RetriedTotal = m.Retried.Load()
	p.DeadLetterTotal = m.DeadLetter.Load()
	p.IndexedTotal = m.Indexed.Load()
	p.IndexFailedTotal = m.IndexFailed.Load()
	p.IndexRetried = m.IndexRetried.Load()
	p.IndexRecovered = m.IndexRecovered.Load()
	p.IndexDeadTotal = m.IndexDeadLetter.Load()
	p.IndexDropped = m.IndexDropped.Load()
	if d, err := h.pool.IndexRetryDepth(ctx); err == nil {
		p.IndexRetryDepth = d
	}
	if d, err := h.pool.IndexDeadDepth(ctx); err == nil {
		p.IndexDeadDepth = d
	}

	if len(hist) > 0 {
		p.ThroughputNow = hist[len(hist)-1].ProcessedPerS
		p.ThroughputAvg1h = telemetry.AvgProcessed(hist)
		p.ThroughputPeak1h = telemetry.PeakProcessed(hist)
		_, _, slope := telemetry.QueueTrend(hist)
		p.QueueSlopePerSec = slope
	}
	// Birikmiş kuyruğun mevcut hızla erime süresi.
	if p.QueueDepth > 0 && p.ThroughputAvg1h > 0.01 {
		p.BacklogETASec = float64(p.QueueDepth) / p.ThroughputAvg1h
	}
	return p
}

func (h *PerformanceHandler) openSearch(ctx context.Context, hist []telemetry.Sample, pg postgresStats, in ingestStats) openSearchSection {
	sec := openSearchSection{
		Limits: shardLimits{
			ShardSizeSoftLimitBytes: search.ShardSizeSoftLimit,
			ShardDocLimit:           search.ShardDocLimit,
			WatermarkHigh:           search.WatermarkHigh,
			WatermarkFlood:          search.WatermarkFlood,
		},
	}
	if h.search == nil {
		sec.LoadLevel = "kapali"
		return sec
	}
	sec.Enabled = true
	sec.IndexName = h.search.IndexName()

	var tel search.Telemetry
	if h.sampler != nil {
		var at time.Time
		tel, at = h.sampler.LastOpenSearch()
		if !at.IsZero() {
			sec.SampledAt = &at
		}
	}
	// Örnekleyici henüz tur atmadıysa (sunucu yeni açıldı) doğrudan sor.
	if !tel.Reachable && tel.Error == "" {
		tel = h.search.Telemetry(ctx)
	}

	sec.Reachable = tel.Reachable
	sec.Error = tel.Error
	sec.Cluster = tel.Cluster
	sec.Index = tel.Index
	sec.Shard = tel.Shard
	sec.Nodes = tel.Nodes

	if len(hist) > 0 {
		last := hist[len(hist)-1]
		sec.IndexPerSec = last.OSIndexPerS
		sec.IndexLatMs = last.OSIndexLatency
		sec.QueryPerSec = last.OSQueryPerS
		sec.QueryLatMs = last.OSQueryLatency
		sec.PeakIndex1h = telemetry.PeakOSIndex(hist)
	}
	sec.LoadLevel = openSearchLoadLevel(tel, sec.IndexLatMs)
	sec.DaysToFull = daysToShardFull(tel, in.EPS24h)
	sec.Drift = h.drift(ctx, tel, pg)
	return sec
}

// openSearchLoadLevel kümenin ne kadar zorlandığını tek kelimeye indirger.
// Sinyaller: JVM heap baskısı, CPU, yazma kuyruğu/reddi ve indeksleme gecikmesi.
func openSearchLoadLevel(tel search.Telemetry, indexLatMs float64) string {
	if !tel.Reachable {
		return "erisilemiyor"
	}
	score := 0
	for _, n := range tel.Nodes {
		switch {
		case n.HeapUsedPercent >= 85:
			score += 3
		case n.HeapUsedPercent >= 75:
			score += 2
		case n.HeapUsedPercent >= 60:
			score++
		}
		switch {
		case n.CPUPercent >= 85:
			score += 3
		case n.CPUPercent >= 60:
			score++
		}
		if n.WriteRejected > 0 {
			score += 3
		}
		if n.WriteQueue > 50 {
			score += 2
		}
		if n.IndexCurrent > 0 {
			score++
		}
	}
	switch {
	case indexLatMs >= 100:
		score += 3
	case indexLatMs >= 30:
		score++
	}
	switch {
	case score >= 8:
		return "kritik"
	case score >= 5:
		return "yuksek"
	case score >= 2:
		return "orta"
	case score >= 1:
		return "dusuk"
	default:
		return "bosta"
	}
}

// daysToShardFull mevcut olay hızıyla shard'ın 50 GB sınırına kaç günde
// ulaşacağını kestirir. Belge başına ortalama boyut indeksin kendisinden alınır.
func daysToShardFull(tel search.Telemetry, eps24h float64) float64 {
	if !tel.Reachable || tel.Shard.BytesPerDoc <= 0 || eps24h <= 0 {
		return 0
	}
	shards := int64(tel.Shard.ShardCount)
	if shards <= 0 {
		shards = 1
	}
	remaining := search.ShardSizeSoftLimit - tel.Shard.BytesPerShard
	if remaining <= 0 {
		return 0
	}
	// Günlük olay → shard başına düşen günlük bayt.
	bytesPerDay := eps24h * 86400 * float64(tel.Shard.BytesPerDoc) / float64(shards)
	if bytesPerDay <= 0 {
		return 0
	}
	return float64(remaining) / bytesPerDay
}

// drift PostgreSQL'deki olay sayısı ile OpenSearch'teki belge sayısını
// karşılaştırır. İki yönlü fark iki AYRI sorunun göstergesidir:
//   - OS < PG  → indeksleme kaybı (olay var ama aranamıyor)
//   - OS > PG  → saklama süresi OpenSearch'e uygulanmıyor (silinmiş olaylar
//     indekste duruyor; hem KVKK/ISO saklama uyumu hem de shard doluluğu sorunu)
func (h *PerformanceHandler) drift(ctx context.Context, tel search.Telemetry, pg postgresStats) driftStats {
	d := driftStats{
		PGEvents:     pg.EventsRows,
		PGExact:      pg.EventsExact,
		OSDocs:       tel.Index.Docs,
		RetentionDay: h.retentionDays(ctx, "event_retention_days"),
	}
	d.Delta = d.OSDocs - d.PGEvents
	if d.Delta > 0 {
		d.StaleInOS = d.Delta
	} else if d.Delta < 0 {
		d.MissingInOS = -d.Delta
	}
	if d.PGEvents > 0 {
		covered := d.OSDocs
		if covered > d.PGEvents {
			covered = d.PGEvents
		}
		d.CoveragePct = float64(covered) / float64(d.PGEvents) * 100
	} else if d.OSDocs == 0 {
		d.CoveragePct = 100
	}
	return d
}

func (h *PerformanceHandler) retentionDays(ctx context.Context, key string) int {
	var s models.AppSetting
	if err := h.db.WithContext(ctx).Where("key = ?", key).First(&s).Error; err != nil {
		return 0
	}
	n, err := strconv.Atoi(s.Value)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func (h *PerformanceHandler) postgres(ctx context.Context) postgresStats {
	var p postgresStats
	db := h.db.WithContext(ctx)

	db.Raw("SELECT pg_database_size(current_database())").Scan(&p.DatabaseBytes)
	db.Raw("SELECT pg_total_relation_size('events')").Scan(&p.EventsBytes)
	db.Raw("SELECT pg_total_relation_size('alerts')").Scan(&p.AlertsBytes)

	// Büyük tabloda COUNT(*) seq scan demek. Planlayıcı tahmini yeterince
	// büyükse tahminle yetiniyoruz; eşiğin altında kesin sayım yapılır.
	var estimate int64
	db.Raw("SELECT COALESCE(reltuples, 0)::bigint FROM pg_class WHERE relname = 'events'").Scan(&estimate)
	if estimate < 2_000_000 {
		db.Raw("SELECT COUNT(*) FROM events").Scan(&p.EventsRows)
		p.EventsExact = true
	} else {
		p.EventsRows = estimate
	}
	db.Raw("SELECT COUNT(*) FROM alerts").Scan(&p.AlertsRows)

	db.Raw(`SELECT COALESCE(SUM(blks_hit) * 100.0 / NULLIF(SUM(blks_hit) + SUM(blks_read), 0), 0)
	        FROM pg_stat_database WHERE datname = current_database()`).Scan(&p.CacheHitPct)
	db.Raw("SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database()").Scan(&p.Connections)
	db.Raw("SELECT setting::bigint FROM pg_settings WHERE name = 'max_connections'").Scan(&p.MaxConnections)

	if sqlDB, err := h.db.DB(); err == nil {
		st := sqlDB.Stats()
		p.PoolOpen = st.OpenConnections
		p.PoolInUse = st.InUse
		p.PoolIdle = st.Idle
		p.PoolWaitCount = st.WaitCount
	}
	if p.EventsRows > 0 {
		p.BytesPerEvent = p.EventsBytes / p.EventsRows
	}
	return p
}

func (h *PerformanceHandler) redisStats(ctx context.Context) redisStats {
	var s redisStats
	if h.rdb == nil {
		return s
	}
	info, err := h.rdb.Info(ctx, "memory", "clients", "stats").Result()
	if err != nil {
		return s
	}
	s.Available = true
	f := parseRedisInfo(info)
	s.UsedMemoryBytes = f.i64("used_memory")
	s.MaxMemoryBytes = f.i64("maxmemory")
	s.FragRatio = f.f64("mem_fragmentation_ratio")
	s.ConnectedClient = f.i64("connected_clients")
	s.BlockedClients = f.i64("blocked_clients")
	s.OpsPerSec = f.i64("instantaneous_ops_per_sec")
	s.KeyspaceHits = f.i64("keyspace_hits")
	s.KeyspaceMisses = f.i64("keyspace_misses")
	s.EvictedKeys = f.i64("evicted_keys")
	if total := s.KeyspaceHits + s.KeyspaceMisses; total > 0 {
		s.HitRatePct = float64(s.KeyspaceHits) / float64(total) * 100
	}
	// CONFIG bazı kurulumlarda kapalıdır (rename-command); hata sessizce geçilir.
	if vals, err := h.rdb.ConfigGet(ctx, "maxmemory-policy").Result(); err == nil {
		s.MaxMemoryPolicy = vals["maxmemory-policy"]
	}
	return s
}

type redisFields map[string]string

func parseRedisInfo(raw string) redisFields {
	out := redisFields{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out[k] = v
	}
	return out
}

func (f redisFields) i64(k string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(f[k]), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func (f redisFields) f64(k string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(f[k]), 64)
	if err != nil {
		return 0
	}
	return v
}
