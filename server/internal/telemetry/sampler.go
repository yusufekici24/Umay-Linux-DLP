// Package telemetry sunucunun ve OpenSearch kümesinin performans göstergelerini
// düzenli aralıklarla örnekleyip bellekte halka tamponda tutar.
//
// Neden: /metrics uçları yalnızca ANLIK değer verir; "OpenSearch ne kadar yoğun
// çalışıyor", "kuyruk birikiyor mu" gibi sorular ancak zaman içindeki eğilimle
// cevaplanır. Prometheus + Grafine kurmak istemeyen kurulumlarda da panelin
// kendi geçmişi olsun diye örnekleme sunucu içinde yapılır.
//
// Tampon bellekte tutulur (yeniden başlatmada sıfırlanır) ve sabit boyutludur —
// varsayılan 15 sn × 240 örnek = son 1 saat.
package telemetry

import (
	"context"
	"sync"
	"time"

	"github.com/linuxdlp/server/internal/search"
	"github.com/linuxdlp/server/internal/worker"
	"github.com/rs/zerolog/log"
)

const (
	DefaultInterval = 15 * time.Second
	DefaultCapacity = 240 // 15 sn × 240 = 1 saat
)

// Sample tek bir örnekleme anı. Kümülatif sayaçlardan türetilen hız alanları
// (…PerSec) bir önceki örneğe göre hesaplanır; ilk örnekte 0'dır.
type Sample struct {
	T time.Time `json:"t"`

	// Boru hattı (Redis kuyruğu + worker havuzu)
	QueueDepth     int64   `json:"queue_depth"`
	DeadLetter     int64   `json:"dead_letter"`
	ProcessedTotal int64   `json:"processed_total"`
	FailedTotal    int64   `json:"failed_total"`
	ProcessedPerS  float64 `json:"processed_per_sec"`
	FailedPerS     float64 `json:"failed_per_sec"`

	// OpenSearch — küme genelinde kümülatif sayaçlardan türetilir
	OSReachable    bool    `json:"os_reachable"`
	OSIndexPerS    float64 `json:"os_index_per_sec"`
	OSIndexLatency float64 `json:"os_index_latency_ms"` // örnek aralığındaki ortalama
	OSQueryPerS    float64 `json:"os_query_per_sec"`
	OSQueryLatency float64 `json:"os_query_latency_ms"`
	OSHeapPct      int     `json:"os_heap_pct"`
	OSCPUPct       int     `json:"os_cpu_pct"`
	OSWriteQueue   int64   `json:"os_write_queue"`
	OSWriteReject  int64   `json:"os_write_rejected"`
	OSDocs         int64   `json:"os_docs"`
	OSStoreBytes   int64   `json:"os_store_bytes"`
	OSShardFillPct float64 `json:"os_shard_fill_pct"`
}

// cumulative bir örnekte tutulan ham kümülatif sayaçlar (hız türetimi için).
type cumulative struct {
	t           time.Time
	processed   int64
	failed      int64
	osIndex     int64
	osIndexTime int64
	osQuery     int64
	osQueryTime int64
	valid       bool
}

type Sampler struct {
	pool     *worker.Pool
	search   *search.Client
	interval time.Duration

	mu      sync.RWMutex
	ring    []Sample
	next    int
	filled  bool
	prev    cumulative
	lastOS  search.Telemetry
	lastAt  time.Time
	stopCh  chan struct{}
	stopped bool
}

func New(pool *worker.Pool, sc *search.Client, interval time.Duration, capacity int) *Sampler {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Sampler{
		pool:     pool,
		search:   sc,
		interval: interval,
		ring:     make([]Sample, capacity),
		stopCh:   make(chan struct{}),
	}
}

func (s *Sampler) Start(ctx context.Context) {
	go func() {
		// İlk örnek hemen alınır ki panel açılışta boş grafik göstermesin.
		s.collect(ctx)
		t := time.NewTicker(s.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-t.C:
				s.collect(ctx)
			}
		}
	}()
	log.Info().Dur("interval", s.interval).Int("capacity", len(s.ring)).
		Msg("performans örnekleyici başlatıldı")
}

func (s *Sampler) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.stopped = true
		close(s.stopCh)
	}
}

// Interval örnekleme aralığını verir (panelde "çözünürlük" göstermek için).
func (s *Sampler) Interval() time.Duration { return s.interval }

func (s *Sampler) collect(ctx context.Context) {
	// Örnekleme asla ana akışı kilitlemesin: kısa timeout.
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	now := time.Now().UTC()
	smp := Sample{T: now}
	cur := cumulative{t: now, valid: true}

	if s.pool != nil {
		if d, err := s.pool.QueueDepth(cctx); err == nil {
			smp.QueueDepth = d
		}
		if d, err := s.pool.DeadLetterDepth(cctx); err == nil {
			smp.DeadLetter = d
		}
		m := s.pool.Metrics()
		smp.ProcessedTotal = m.Processed.Load()
		smp.FailedTotal = m.Failed.Load()
		cur.processed = smp.ProcessedTotal
		cur.failed = smp.FailedTotal
	}

	var osTel search.Telemetry
	if s.search != nil {
		osTel = s.search.Telemetry(cctx)
		smp.OSReachable = osTel.Reachable
		smp.OSDocs = osTel.Index.Docs
		smp.OSStoreBytes = osTel.Index.StoreBytes
		smp.OSShardFillPct = osTel.Shard.FillPercent
		smp.OSWriteQueue = sumWriteQueue(osTel.Nodes)
		smp.OSWriteReject = sumWriteRejected(osTel.Nodes)
		smp.OSHeapPct = maxHeapPct(osTel.Nodes)
		smp.OSCPUPct = maxCPUPct(osTel.Nodes)
		cur.osIndex, cur.osIndexTime = sumIndexing(osTel.Nodes)
		cur.osQuery, cur.osQueryTime = sumSearching(osTel.Nodes)
	}

	// Hız türetimi: kümülatif sayaç farkı / geçen süre.
	s.mu.Lock()
	prev := s.prev
	if prev.valid {
		elapsed := now.Sub(prev.t).Seconds()
		if elapsed > 0 {
			smp.ProcessedPerS = rate(cur.processed, prev.processed, elapsed)
			smp.FailedPerS = rate(cur.failed, prev.failed, elapsed)
			smp.OSIndexPerS = rate(cur.osIndex, prev.osIndex, elapsed)
			smp.OSQueryPerS = rate(cur.osQuery, prev.osQuery, elapsed)
			// Ortalama gecikme: aradaki toplam süre / aradaki işlem sayısı.
			smp.OSIndexLatency = avgLatency(cur.osIndexTime-prev.osIndexTime, cur.osIndex-prev.osIndex)
			smp.OSQueryLatency = avgLatency(cur.osQueryTime-prev.osQueryTime, cur.osQuery-prev.osQuery)
		}
	}
	s.prev = cur
	s.ring[s.next] = smp
	s.next = (s.next + 1) % len(s.ring)
	if s.next == 0 {
		s.filled = true
	}
	if s.search != nil {
		s.lastOS = osTel
	}
	s.lastAt = now
	s.mu.Unlock()
}

// rate sayaç geriye gittiyse (OpenSearch/sunucu yeniden başladı) 0 döner —
// aksi halde grafikte devasa negatif/pozitif sıçrama oluşurdu.
func rate(cur, prev int64, elapsed float64) float64 {
	if cur < prev || elapsed <= 0 {
		return 0
	}
	return float64(cur-prev) / elapsed
}

func avgLatency(deltaMs, deltaOps int64) float64 {
	if deltaOps <= 0 || deltaMs < 0 {
		return 0
	}
	return float64(deltaMs) / float64(deltaOps)
}

// Samples halka tamponu eskiden yeniye sıralı kopya olarak verir.
func (s *Sampler) Samples() []Sample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.samplesLocked()
}

func (s *Sampler) samplesLocked() []Sample {
	n := len(s.ring)
	out := make([]Sample, 0, n)
	if s.filled {
		for i := 0; i < n; i++ {
			out = append(out, s.ring[(s.next+i)%n])
		}
		return out
	}
	out = append(out, s.ring[:s.next]...)
	return out
}

// Latest en son örneği verir.
func (s *Sampler) Latest() (Sample, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.filled && s.next == 0 {
		return Sample{}, false
	}
	idx := (s.next - 1 + len(s.ring)) % len(s.ring)
	return s.ring[idx], true
}

// LastOpenSearch en son toplanan OpenSearch görüntüsünü verir. Panel isteği
// geldiğinde kümeyi tekrar sorgulamak yerine bu önbellek kullanılır (istek
// başına _nodes/stats çağrısı yapılmaz).
func (s *Sampler) LastOpenSearch() (search.Telemetry, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastOS, s.lastAt
}

// Window son d süresine düşen örnekleri verir.
func (s *Sampler) Window(d time.Duration) []Sample {
	all := s.Samples()
	if d <= 0 {
		return all
	}
	cutoff := time.Now().UTC().Add(-d)
	for i, smp := range all {
		if smp.T.After(cutoff) {
			return all[i:]
		}
	}
	return nil
}

// PeakProcessed pencere içindeki en yüksek işlenme hızını verir (tepe yük).
func PeakProcessed(samples []Sample) float64 {
	peak := 0.0
	for _, s := range samples {
		if s.ProcessedPerS > peak {
			peak = s.ProcessedPerS
		}
	}
	return peak
}

// AvgProcessed pencere ortalaması.
func AvgProcessed(samples []Sample) float64 {
	if len(samples) == 0 {
		return 0
	}
	sum := 0.0
	for _, s := range samples {
		sum += s.ProcessedPerS
	}
	return sum / float64(len(samples))
}

// PeakOSIndex pencere içindeki en yüksek OpenSearch indeksleme hızı.
func PeakOSIndex(samples []Sample) float64 {
	peak := 0.0
	for _, s := range samples {
		if s.OSIndexPerS > peak {
			peak = s.OSIndexPerS
		}
	}
	return peak
}

// QueueTrend kuyruğun pencere başındaki ve sonundaki derinliği ile eğilimi.
// Pozitif değer birikme, negatif değer erime demektir (olay/saniye).
func QueueTrend(samples []Sample) (first, last int64, slopePerSec float64) {
	if len(samples) < 2 {
		if len(samples) == 1 {
			return samples[0].QueueDepth, samples[0].QueueDepth, 0
		}
		return 0, 0, 0
	}
	f, l := samples[0], samples[len(samples)-1]
	elapsed := l.T.Sub(f.T).Seconds()
	if elapsed <= 0 {
		return f.QueueDepth, l.QueueDepth, 0
	}
	return f.QueueDepth, l.QueueDepth, float64(l.QueueDepth-f.QueueDepth) / elapsed
}

func sumIndexing(nodes []search.NodeStat) (total, timeMs int64) {
	for _, n := range nodes {
		total += n.IndexTotal
		timeMs += n.IndexTimeMs
	}
	return
}

func sumSearching(nodes []search.NodeStat) (total, timeMs int64) {
	for _, n := range nodes {
		total += n.QueryTotal
		timeMs += n.QueryTimeMs
	}
	return
}

func sumWriteQueue(nodes []search.NodeStat) (v int64) {
	for _, n := range nodes {
		v += n.WriteQueue
	}
	return
}

func sumWriteRejected(nodes []search.NodeStat) (v int64) {
	for _, n := range nodes {
		v += n.WriteRejected
	}
	return
}

func maxHeapPct(nodes []search.NodeStat) (v int) {
	for _, n := range nodes {
		if n.HeapUsedPercent > v {
			v = n.HeapUsedPercent
		}
	}
	return
}

func maxCPUPct(nodes []search.NodeStat) (v int) {
	for _, n := range nodes {
		if n.CPUPercent > v {
			v = n.CPUPercent
		}
	}
	return
}
