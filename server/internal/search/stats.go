package search

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// Kapasite eşikleri — performans ekranındaki "shard dolu mu?" değerlendirmesi
// bu sabitlere göre yapılır.
const (
	// ShardSizeSoftLimit: OpenSearch/Lucene önerisi — tek bir shard 50 GB'ı
	// aşmamalı. Aşıldığında sorgu gecikmesi ve merge maliyeti hızla artar,
	// shard'ı bölmek (reindex/rollover) gerekir.
	ShardSizeSoftLimit int64 = 50 << 30
	// ShardDocLimit: Lucene'in shard başına belge SERT sınırı (~2.1 milyar).
	// Bu sınıra ulaşan shard'a tek bir belge daha yazılamaz.
	ShardDocLimit int64 = 2147483519

	// Disk watermark eşikleri (OpenSearch varsayılanları). high aşılınca küme
	// o düğüme yeni shard atamaz, flood aşılınca indeksler salt-okunur olur.
	WatermarkLow   = 85.0
	WatermarkHigh  = 90.0
	WatermarkFlood = 95.0
)

// nodeStatsFilter yalnızca ihtiyacımız olan alanları çeker; _nodes/stats tam
// yanıtı yüzlerce KB olabilir ve bu uç 15 saniyede bir örnekleniyor.
const nodeStatsFilter = "nodes.*.name,nodes.*.roles," +
	"nodes.*.os.cpu.percent,nodes.*.os.cpu.load_average.1m," +
	"nodes.*.jvm.mem.heap_used_in_bytes,nodes.*.jvm.mem.heap_max_in_bytes,nodes.*.jvm.mem.heap_used_percent," +
	"nodes.*.jvm.gc.collectors.old.collection_count,nodes.*.jvm.gc.collectors.old.collection_time_in_millis," +
	"nodes.*.fs.total.total_in_bytes,nodes.*.fs.total.available_in_bytes," +
	"nodes.*.indices.indexing.index_total,nodes.*.indices.indexing.index_time_in_millis,nodes.*.indices.indexing.index_current," +
	"nodes.*.indices.search.query_total,nodes.*.indices.search.query_time_in_millis," +
	"nodes.*.indices.segments.count," +
	"nodes.*.thread_pool.write.queue,nodes.*.thread_pool.write.active,nodes.*.thread_pool.write.rejected," +
	"nodes.*.thread_pool.search.queue,nodes.*.thread_pool.search.active,nodes.*.thread_pool.search.rejected"

// Telemetry OpenSearch kümesinin tek seferlik performans + kapasite görüntüsü.
type Telemetry struct {
	Reachable bool          `json:"reachable"`
	Error     string        `json:"error,omitempty"`
	TookMs    int64         `json:"took_ms"`
	Cluster   ClusterHealth `json:"cluster"`
	Index     IndexInfo     `json:"index"`
	Shard     ShardCapacity `json:"shard"`
	Nodes     []NodeStat    `json:"nodes"`
}

type ClusterHealth struct {
	Name                string  `json:"name"`
	Status              string  `json:"status"` // green / yellow / red
	Nodes               int     `json:"nodes"`
	DataNodes           int     `json:"data_nodes"`
	ActivePrimaryShards int     `json:"active_primary_shards"`
	ActiveShards        int     `json:"active_shards"`
	RelocatingShards    int     `json:"relocating_shards"`
	InitializingShards  int     `json:"initializing_shards"`
	UnassignedShards    int     `json:"unassigned_shards"`
	ActiveShardsPercent float64 `json:"active_shards_percent"`
	PendingTasks        int     `json:"pending_tasks"`
	TaskMaxWaitingMs    int64   `json:"task_max_waiting_ms"`
}

type IndexInfo struct {
	Name          string `json:"name"`
	Exists        bool   `json:"exists"`
	Health        string `json:"health"`
	Status        string `json:"status"`
	PrimaryShards int    `json:"primary_shards"`
	Replicas      int    `json:"replicas"`
	Docs          int64  `json:"docs"`
	DocsDeleted   int64  `json:"docs_deleted"`
	StoreBytes    int64  `json:"store_bytes"`         // replikalar dahil toplam
	PrimaryBytes  int64  `json:"primary_store_bytes"` // yalnızca primary'ler
	Segments      int64  `json:"segments"`
	IndexTotal    int64  `json:"index_total"` // kümülatif indeksleme sayacı
	IndexTimeMs   int64  `json:"index_time_ms"`
	IndexFailed   int64  `json:"index_failed"`
	QueryTotal    int64  `json:"query_total"`
	QueryTimeMs   int64  `json:"query_time_ms"`
	MergeCurrent  int64  `json:"merge_current"`
	RefreshTimeMs int64  `json:"refresh_time_ms"`
}

// ShardCapacity "shard'lar dolu mu?" sorusunun sayısal cevabı.
type ShardCapacity struct {
	ShardCount    int     `json:"shard_count"`
	BytesPerShard int64   `json:"bytes_per_shard"`
	DocsPerShard  int64   `json:"docs_per_shard"`
	BytesPerDoc   int64   `json:"bytes_per_doc"`
	SizePercent   float64 `json:"size_percent"` // 50 GB yumuşak sınıra göre doluluk
	DocsPercent   float64 `json:"docs_percent"` // 2.1 milyar sert sınıra göre doluluk
	FillPercent   float64 `json:"fill_percent"` // ikisinin büyüğü — ekrandaki doluluk
	Verdict       string  `json:"verdict"`      // ok / watch / critical
}

type NodeStat struct {
	Name            string   `json:"name"`
	Roles           []string `json:"roles"`
	CPUPercent      int      `json:"cpu_percent"`
	Load1m          float64  `json:"load_1m"`
	HeapUsedBytes   int64    `json:"heap_used_bytes"`
	HeapMaxBytes    int64    `json:"heap_max_bytes"`
	HeapUsedPercent int      `json:"heap_used_percent"`
	OldGCCount      int64    `json:"old_gc_count"`
	OldGCTimeMs     int64    `json:"old_gc_time_ms"`
	DiskTotalBytes  int64    `json:"disk_total_bytes"`
	DiskFreeBytes   int64    `json:"disk_free_bytes"`
	DiskUsedPercent float64  `json:"disk_used_percent"`
	Watermark       string   `json:"watermark"` // ok / low / high / flood
	IndexTotal      int64    `json:"index_total"`
	IndexTimeMs     int64    `json:"index_time_ms"`
	IndexCurrent    int64    `json:"index_current"`
	QueryTotal      int64    `json:"query_total"`
	QueryTimeMs     int64    `json:"query_time_ms"`
	Segments        int64    `json:"segments"`
	WriteQueue      int64    `json:"write_queue"`
	WriteActive     int64    `json:"write_active"`
	WriteRejected   int64    `json:"write_rejected"`
	SearchQueue     int64    `json:"search_queue"`
	SearchActive    int64    `json:"search_active"`
	SearchRejected  int64    `json:"search_rejected"`
}

// IndexName yapılandırılmış indeks adını verir (rapor başlıkları için).
func (c *Client) IndexName() string { return c.cfg.Index }

// Telemetry kümeden sağlık, indeks ve düğüm istatistiklerini toplar.
// Herhangi bir alt çağrı başarısız olsa da elde edilen kısım döndürülür —
// performans ekranı kısmi veriyle de anlamlı kalır.
func (c *Client) Telemetry(ctx context.Context) Telemetry {
	if ctx == nil {
		ctx = context.Background()
	}
	t0 := time.Now()
	out := Telemetry{Index: IndexInfo{Name: c.cfg.Index}}

	health, err := c.clusterHealth(ctx)
	if err != nil {
		out.Error = err.Error()
		out.TookMs = time.Since(t0).Milliseconds()
		return out
	}
	out.Reachable = true
	out.Cluster = health

	if info, err := c.indexInfo(ctx); err == nil {
		out.Index = info
	} else {
		out.Index.Name = c.cfg.Index
	}
	if nodes, err := c.nodeStats(ctx); err == nil {
		out.Nodes = nodes
	}

	out.Shard = computeShardCapacity(out.Index)
	out.TookMs = time.Since(t0).Milliseconds()
	return out
}

func computeShardCapacity(idx IndexInfo) ShardCapacity {
	shards := idx.PrimaryShards
	if shards <= 0 {
		shards = 1
	}
	cap := ShardCapacity{ShardCount: shards, Verdict: "ok"}
	cap.BytesPerShard = idx.PrimaryBytes / int64(shards)
	cap.DocsPerShard = idx.Docs / int64(shards)
	if idx.Docs > 0 {
		cap.BytesPerDoc = idx.PrimaryBytes / idx.Docs
	}
	cap.SizePercent = pct(cap.BytesPerShard, ShardSizeSoftLimit)
	cap.DocsPercent = pct(cap.DocsPerShard, ShardDocLimit)

	cap.FillPercent = cap.SizePercent
	if cap.DocsPercent > cap.FillPercent {
		cap.FillPercent = cap.DocsPercent
	}
	switch {
	case cap.FillPercent >= 85:
		cap.Verdict = "critical"
	case cap.FillPercent >= 60:
		cap.Verdict = "watch"
	}
	return cap
}

func pct(v, limit int64) float64 {
	if limit <= 0 {
		return 0
	}
	return float64(v) / float64(limit) * 100
}

func (c *Client) clusterHealth(ctx context.Context) (ClusterHealth, error) {
	var raw struct {
		ClusterName                 string  `json:"cluster_name"`
		Status                      string  `json:"status"`
		NumberOfNodes               int     `json:"number_of_nodes"`
		NumberOfDataNodes           int     `json:"number_of_data_nodes"`
		ActivePrimaryShards         int     `json:"active_primary_shards"`
		ActiveShards                int     `json:"active_shards"`
		RelocatingShards            int     `json:"relocating_shards"`
		InitializingShards          int     `json:"initializing_shards"`
		UnassignedShards            int     `json:"unassigned_shards"`
		NumberOfPendingTasks        int     `json:"number_of_pending_tasks"`
		TaskMaxWaitingInQueueMillis int64   `json:"task_max_waiting_in_queue_millis"`
		ActiveShardsPercent         float64 `json:"active_shards_percent_as_number"`
	}
	if err := c.getJSON(ctx, "/_cluster/health", &raw); err != nil {
		return ClusterHealth{}, err
	}
	return ClusterHealth{
		Name:                raw.ClusterName,
		Status:              raw.Status,
		Nodes:               raw.NumberOfNodes,
		DataNodes:           raw.NumberOfDataNodes,
		ActivePrimaryShards: raw.ActivePrimaryShards,
		ActiveShards:        raw.ActiveShards,
		RelocatingShards:    raw.RelocatingShards,
		InitializingShards:  raw.InitializingShards,
		UnassignedShards:    raw.UnassignedShards,
		ActiveShardsPercent: raw.ActiveShardsPercent,
		PendingTasks:        raw.NumberOfPendingTasks,
		TaskMaxWaitingMs:    raw.TaskMaxWaitingInQueueMillis,
	}, nil
}

// indexInfo _cat/indices (shard/replika/boyut) ile _stats (sayaçlar) sonuçlarını
// birleştirir. İndeks henüz yoksa Exists=false döner (hata değil).
func (c *Client) indexInfo(ctx context.Context) (IndexInfo, error) {
	info := IndexInfo{Name: c.cfg.Index}

	var rows []map[string]string
	err := c.getJSON(ctx, "/_cat/indices/"+c.cfg.Index+"?format=json&bytes=b", &rows)
	if err != nil {
		// 404: indeks henüz oluşmamış (ilk olay gelmeden normal).
		if isNotFound(err) {
			return info, nil
		}
		return info, err
	}
	if len(rows) > 0 {
		r := rows[0]
		info.Exists = true
		info.Health = r["health"]
		info.Status = r["status"]
		info.PrimaryShards = atoiOr(r["pri"], 1)
		info.Replicas = atoiOr(r["rep"], 0)
		info.Docs = atoi64(r["docs.count"])
		info.DocsDeleted = atoi64(r["docs.deleted"])
		info.StoreBytes = atoi64(r["store.size"])
		info.PrimaryBytes = atoi64(r["pri.store.size"])
		if info.PrimaryBytes == 0 {
			info.PrimaryBytes = info.StoreBytes
		}
	}

	// Sayaçlar _all.primaries altında; iç içe olduğu için iki adımda çözülür.
	var statsWrap struct {
		All struct {
			Primaries json.RawMessage `json:"primaries"`
		} `json:"_all"`
	}
	if err := c.getJSON(ctx, "/"+c.cfg.Index+"/_stats", &statsWrap); err == nil && len(statsWrap.All.Primaries) > 0 {
		var p struct {
			Docs struct {
				Count int64 `json:"count"`
			} `json:"docs"`
			Indexing struct {
				IndexTotal    int64 `json:"index_total"`
				IndexTimeInMs int64 `json:"index_time_in_millis"`
				IndexFailed   int64 `json:"index_failed"`
			} `json:"indexing"`
			Search struct {
				QueryTotal    int64 `json:"query_total"`
				QueryTimeInMs int64 `json:"query_time_in_millis"`
			} `json:"search"`
			Merges struct {
				Current int64 `json:"current"`
			} `json:"merges"`
			Refresh struct {
				TotalTimeInMs int64 `json:"total_time_in_millis"`
			} `json:"refresh"`
			Segments struct {
				Count int64 `json:"count"`
			} `json:"segments"`
		}
		if json.Unmarshal(statsWrap.All.Primaries, &p) == nil {
			info.IndexTotal = p.Indexing.IndexTotal
			info.IndexTimeMs = p.Indexing.IndexTimeInMs
			info.IndexFailed = p.Indexing.IndexFailed
			info.QueryTotal = p.Search.QueryTotal
			info.QueryTimeMs = p.Search.QueryTimeInMs
			info.MergeCurrent = p.Merges.Current
			info.RefreshTimeMs = p.Refresh.TotalTimeInMs
			info.Segments = p.Segments.Count
			if info.Docs == 0 {
				info.Docs = p.Docs.Count
			}
		}
	}
	return info, nil
}

func (c *Client) nodeStats(ctx context.Context) ([]NodeStat, error) {
	var raw struct {
		Nodes map[string]struct {
			Name  string   `json:"name"`
			Roles []string `json:"roles"`
			OS    struct {
				CPU struct {
					Percent     int `json:"percent"`
					LoadAverage struct {
						OneMinute float64 `json:"1m"`
					} `json:"load_average"`
				} `json:"cpu"`
			} `json:"os"`
			JVM struct {
				Mem struct {
					HeapUsedInBytes int64 `json:"heap_used_in_bytes"`
					HeapMaxInBytes  int64 `json:"heap_max_in_bytes"`
					HeapUsedPercent int   `json:"heap_used_percent"`
				} `json:"mem"`
				GC struct {
					Collectors struct {
						Old struct {
							CollectionCount    int64 `json:"collection_count"`
							CollectionTimeInMs int64 `json:"collection_time_in_millis"`
						} `json:"old"`
					} `json:"collectors"`
				} `json:"gc"`
			} `json:"jvm"`
			FS struct {
				Total struct {
					TotalInBytes     int64 `json:"total_in_bytes"`
					AvailableInBytes int64 `json:"available_in_bytes"`
				} `json:"total"`
			} `json:"fs"`
			Indices struct {
				Indexing struct {
					IndexTotal    int64 `json:"index_total"`
					IndexTimeInMs int64 `json:"index_time_in_millis"`
					IndexCurrent  int64 `json:"index_current"`
				} `json:"indexing"`
				Search struct {
					QueryTotal    int64 `json:"query_total"`
					QueryTimeInMs int64 `json:"query_time_in_millis"`
				} `json:"search"`
				Segments struct {
					Count int64 `json:"count"`
				} `json:"segments"`
			} `json:"indices"`
			ThreadPool struct {
				Write  threadPoolStat `json:"write"`
				Search threadPoolStat `json:"search"`
			} `json:"thread_pool"`
		} `json:"nodes"`
	}
	if err := c.getJSON(ctx, "/_nodes/stats/os,jvm,fs,indices,thread_pool?filter_path="+nodeStatsFilter, &raw); err != nil {
		return nil, err
	}

	out := make([]NodeStat, 0, len(raw.Nodes))
	for _, n := range raw.Nodes {
		ns := NodeStat{
			Name:            n.Name,
			Roles:           n.Roles,
			CPUPercent:      n.OS.CPU.Percent,
			Load1m:          n.OS.CPU.LoadAverage.OneMinute,
			HeapUsedBytes:   n.JVM.Mem.HeapUsedInBytes,
			HeapMaxBytes:    n.JVM.Mem.HeapMaxInBytes,
			HeapUsedPercent: n.JVM.Mem.HeapUsedPercent,
			OldGCCount:      n.JVM.GC.Collectors.Old.CollectionCount,
			OldGCTimeMs:     n.JVM.GC.Collectors.Old.CollectionTimeInMs,
			DiskTotalBytes:  n.FS.Total.TotalInBytes,
			DiskFreeBytes:   n.FS.Total.AvailableInBytes,
			IndexTotal:      n.Indices.Indexing.IndexTotal,
			IndexTimeMs:     n.Indices.Indexing.IndexTimeInMs,
			IndexCurrent:    n.Indices.Indexing.IndexCurrent,
			QueryTotal:      n.Indices.Search.QueryTotal,
			QueryTimeMs:     n.Indices.Search.QueryTimeInMs,
			Segments:        n.Indices.Segments.Count,
			WriteQueue:      n.ThreadPool.Write.Queue,
			WriteActive:     n.ThreadPool.Write.Active,
			WriteRejected:   n.ThreadPool.Write.Rejected,
			SearchQueue:     n.ThreadPool.Search.Queue,
			SearchActive:    n.ThreadPool.Search.Active,
			SearchRejected:  n.ThreadPool.Search.Rejected,
		}
		if ns.DiskTotalBytes > 0 {
			used := ns.DiskTotalBytes - ns.DiskFreeBytes
			ns.DiskUsedPercent = float64(used) / float64(ns.DiskTotalBytes) * 100
		}
		ns.Watermark = watermarkOf(ns.DiskUsedPercent)
		out = append(out, ns)
	}
	return out, nil
}

type threadPoolStat struct {
	Queue    int64 `json:"queue"`
	Active   int64 `json:"active"`
	Rejected int64 `json:"rejected"`
}

func watermarkOf(usedPct float64) string {
	switch {
	case usedPct >= WatermarkFlood:
		return "flood"
	case usedPct >= WatermarkHigh:
		return "high"
	case usedPct >= WatermarkLow:
		return "low"
	default:
		return "ok"
	}
}

type httpStatusError struct {
	code int
	path string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("OpenSearch %s: HTTP %d", e.path, e.code)
}

func isNotFound(err error) bool {
	se, ok := err.(*httpStatusError)
	return ok && se.code == http.StatusNotFound
}

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL+path, nil)
	if err != nil {
		return err
	}
	if c.cfg.Username != "" {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return &httpStatusError{code: resp.StatusCode, path: path}
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func atoi64(s string) int64 {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func atoiOr(s string, def int) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}
