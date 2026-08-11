package api

import (
	"strings"
	"testing"

	"github.com/linuxdlp/server/internal/search"
)

func findAssessment(t *testing.T, as []assessment, id string) assessment {
	t.Helper()
	for _, a := range as {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("%q değerlendirmesi üretilmedi (üretilenler: %v)", id, idsOf(as))
	return assessment{}
}

func idsOf(as []assessment) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.ID)
	}
	return out
}

// saglikliRapor: her şeyin yolunda olduğu temel senaryo.
func saglikliRapor() performanceReport {
	return performanceReport{
		Ingest: ingestStats{Events24h: 86400, EPS24h: 1, EPS5m: 1, ActiveAgents: 10, PerAgentDay: 8640},
		Pipeline: pipelineStats{
			Workers: 8, QueueDepth: 3, ThroughputAvg1h: 1.0, ThroughputPeak1h: 4,
			ProcessedTotal: 100000, IndexedTotal: 100000,
		},
		OpenSearch: openSearchSection{
			Enabled: true, Reachable: true, IndexName: "linuxdlp-events", LoadLevel: "dusuk",
			Cluster: search.ClusterHealth{Status: "green", Nodes: 1, DataNodes: 1, ActiveShards: 1},
			Index:   search.IndexInfo{Exists: true, PrimaryShards: 1, Replicas: 0, Docs: 100000, StoreBytes: 1 << 30},
			Shard:   search.ShardCapacity{ShardCount: 1, BytesPerShard: 1 << 30, DocsPerShard: 100000, BytesPerDoc: 10000, Verdict: "ok", FillPercent: 2},
			Nodes: []search.NodeStat{{
				Name: "os-1", HeapUsedPercent: 40, HeapMaxBytes: 4 << 30, HeapUsedBytes: 1 << 30,
				DiskTotalBytes: 500 << 30, DiskFreeBytes: 400 << 30, DiskUsedPercent: 20, Watermark: "ok",
			}},
			Drift: driftStats{PGEvents: 100000, OSDocs: 100000, CoveragePct: 100, RetentionDay: 365},
		},
		Postgres: postgresStats{DatabaseBytes: 2 << 30, EventsBytes: 1 << 30, EventsRows: 100000, CacheHitPct: 99.5, Connections: 10, MaxConnections: 100, BytesPerEvent: 10000},
		Redis:    redisStats{Available: true, UsedMemoryBytes: 100 << 20, MaxMemoryBytes: 1 << 30},
	}
}

func TestAssess_SaglikliSistemdeKritikBulguYok(t *testing.T) {
	h := &PerformanceHandler{}
	as := h.assess(saglikliRapor())
	for _, a := range as {
		if a.Level == lvCritical || a.Level == lvWarn {
			t.Errorf("sağlıklı sistemde %q bulgusu %q seviyesinde: %s", a.ID, a.Level, a.Finding)
		}
	}
	if got := worstLevel(as); got != lvOK && got != lvInfo {
		t.Errorf("genel karar ok/info bekleniyordu, %q geldi", got)
	}
}

// Kullanıcının asıl sorusu: Filebeat gerekli mi? Kayıp yokken cevap "hayır".
func TestAssess_FilebeatKaypYokkanGereksiz(t *testing.T) {
	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(saglikliRapor()), "filebeat_verdict")
	if a.Level != lvOK {
		t.Errorf("kayıp yokken seviye ok bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Title, "gerekmiyor") {
		t.Errorf("başlık Filebeat'in gereksizliğini söylemeliydi: %q", a.Title)
	}
	// Gerekçe mimariyi açıklamalı ki karar denetlenebilir olsun.
	for _, kelime := range []string{"Redis", "dead-letter", "PostgreSQL"} {
		if !strings.Contains(a.Finding, kelime) {
			t.Errorf("gerekçede %q geçmeliydi: %s", kelime, a.Finding)
		}
	}
}

// İndeksleme hatası artık yeniden deneniyor: bekleyen denemeler geçici bir
// durumdur, kalıcı kayıp sayılmaz.
func TestAssess_BekleyenYenidenDenemelerBilgiSeviyesinde(t *testing.T) {
	rep := saglikliRapor()
	rep.Pipeline.IndexFailedTotal = 250
	rep.Pipeline.IndexRetryDepth = 250

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "index_loss")
	if a.Level != lvInfo {
		t.Fatalf("bekleyen denemede info bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Finding, "250") {
		t.Errorf("bulgu bekleyen sayısını içermeliydi: %s", a.Finding)
	}
}

// Hata olmuş ama yeniden deneme kurtarmışsa sonuç sağlıklıdır.
func TestAssess_KurtarilanIndekslemeSaglikli(t *testing.T) {
	rep := saglikliRapor()
	rep.Pipeline.IndexFailedTotal = 250
	rep.Pipeline.IndexRecovered = 250

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "index_loss")
	if a.Level != lvOK {
		t.Fatalf("kurtarılmış hatalarda ok bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Title, "kurtarıldı") {
		t.Errorf("başlık kurtarmayı belirtmeliydi: %q", a.Title)
	}
}

// Denemeler tükendiyse gerçek kayıp vardır.
func TestAssess_IndexDeadLetterKayipSayilir(t *testing.T) {
	rep := saglikliRapor()
	rep.Pipeline.IndexFailedTotal = 5000
	rep.Pipeline.IndexDeadDepth = 5000
	rep.Pipeline.IndexDeadTotal = 5000

	h := &PerformanceHandler{}
	as := h.assess(rep)

	loss := findAssessment(t, as, "index_loss")
	if loss.Level != lvCritical {
		t.Fatalf("5000 kalıcı kayıpta critical bekleniyordu, %q geldi", loss.Level)
	}

	// Filebeat kararı bu durumda bile değişmemeli: sorun taşıma katmanında değil.
	fb := findAssessment(t, as, "filebeat_verdict")
	if !strings.Contains(fb.Title, "çözüm değil") {
		t.Errorf("Filebeat yine çözüm olmamalıydı: %q", fb.Title)
	}
	if !strings.Contains(fb.Action, "kök nedene") {
		t.Errorf("eylem kök nedene yönlendirmeliydi: %s", fb.Action)
	}
}

// Sayaçlar temizken indekste eksik varsa bu geçmiş bir kesintiden kalmadır.
func TestAssess_GecmistenKalanEksikUyarir(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Drift = driftStats{PGEvents: 100000, OSDocs: 90000, MissingInOS: 10000, CoveragePct: 90}

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "index_loss")
	if a.Level != lvWarn {
		t.Fatalf("geçmişten kalan eksikte warn bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Action, "yeniden indeksleyin") {
		t.Errorf("eylem yeniden indekslemeyi önermeliydi: %s", a.Action)
	}
}

// Saklama artık indekse de uygulanıyor: fark yoksa sonuç sağlıklıdır.
func TestAssess_SaklamaIndekseDeUygulaniyor(t *testing.T) {
	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(saglikliRapor()), "retention_opensearch")
	if a.Level != lvOK {
		t.Fatalf("fark yokken ok bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Title, "uygulanıyor") {
		t.Errorf("başlık uygulandığını söylemeliydi: %q", a.Title)
	}
}

// İki süpürme turu arasında küçük fark normaldir, uyarıya gerek yok.
func TestAssess_KucukSaklamaFarkiBilgiSeviyesinde(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Drift = driftStats{PGEvents: 100000, OSDocs: 105000, StaleInOS: 5000, CoveragePct: 100, RetentionDay: 90}

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "retention_opensearch")
	if a.Level != lvInfo {
		t.Fatalf("küçük farkta info bekleniyordu, %q geldi", a.Level)
	}
}

// Büyük ve kalıcı fark, indeks temizliğinin başarısız olduğunu gösterir.
func TestAssess_BuyukSaklamaFarkiUyarir(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Drift = driftStats{PGEvents: 100000, OSDocs: 400000, StaleInOS: 300000, CoveragePct: 100, RetentionDay: 90}

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "retention_opensearch")
	if a.Level != lvWarn {
		t.Errorf("PG'nin 3 katı fazlalıkta warn bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Action, "watermark") {
		t.Errorf("eylem olası kök nedeni belirtmeliydi: %s", a.Action)
	}
}

// Yanlış düşürme politikası, eviction sayacı artmadan ÖNCE yakalanmalı.
func TestAssess_RedisDusurmePolitikasi(t *testing.T) {
	rep := saglikliRapor()
	rep.Redis.MaxMemoryPolicy = "allkeys-lru"
	rep.Redis.MaxMemoryBytes = 1 << 30

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "redis_policy")
	if a.Level != lvCritical {
		t.Fatalf("bellek sınırı + eviction politikasında critical bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Action, "noeviction") {
		t.Errorf("eylem noeviction önermeliydi: %s", a.Action)
	}

	// Sınır yoksa risk ertelenmiştir: uyarı ama kritik değil.
	rep.Redis.MaxMemoryBytes = 0
	if a := findAssessment(t, h.assess(rep), "redis_policy"); a.Level != lvWarn {
		t.Errorf("sınırsız bellekte warn bekleniyordu, %q geldi", a.Level)
	}

	// Doğru politikada bulgu üretilmemeli.
	rep.Redis.MaxMemoryPolicy = "noeviction"
	for _, x := range h.assess(rep) {
		if x.ID == "redis_policy" {
			t.Error("noeviction ayarlıyken bulgu üretilmemeliydi")
		}
	}
}

func TestAssess_ShardDolulukKritikOlunca(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Shard = search.ShardCapacity{
		ShardCount: 1, BytesPerShard: search.ShardSizeSoftLimit / 100 * 92,
		DocsPerShard: 500_000_000, BytesPerDoc: 100, FillPercent: 92, SizePercent: 92, Verdict: "critical",
	}
	rep.OpenSearch.DaysToFull = 12

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "shard_fill")
	if a.Level != lvCritical {
		t.Fatalf("critical bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Action, "rollover") {
		t.Errorf("eylem rollover önermeliydi: %s", a.Action)
	}
	if !strings.Contains(a.Finding, "12 gün") {
		t.Errorf("bulgu doluluk projeksiyonunu içermeliydi: %s", a.Finding)
	}
}

func TestAssess_KumeErisilemiyorsaTekKritikBulgu(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Reachable = false
	rep.OpenSearch.Error = "connection refused"

	h := &PerformanceHandler{}
	as := h.assess(rep)
	a := findAssessment(t, as, "opensearch_status")
	if a.Level != lvCritical {
		t.Fatalf("erişilemeyen kümede critical bekleniyordu, %q geldi", a.Level)
	}
	// Erişim yokken shard/heap gibi türev bulgular üretilmemeli.
	for _, id := range []string{"shard_fill", "jvm_heap", "cluster_status"} {
		for _, x := range as {
			if x.ID == id {
				t.Errorf("küme erişilemezken %q bulgusu üretilmemeliydi", id)
			}
		}
	}
}

func TestAssess_TekDugumdeSariDurumBilgiSeviyesinde(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Cluster = search.ClusterHealth{Status: "yellow", Nodes: 1, DataNodes: 1, UnassignedShards: 1}
	rep.OpenSearch.Index.Replicas = 1

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "cluster_status")
	if a.Level != lvInfo {
		t.Fatalf("tek düğümlü kurulumda sarı durum info olmalıydı, %q geldi", a.Level)
	}
}

func TestAssess_CokDugumdeSariDurumUyari(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Cluster = search.ClusterHealth{Status: "yellow", Nodes: 3, DataNodes: 3, UnassignedShards: 2}
	rep.OpenSearch.Index.Replicas = 1

	h := &PerformanceHandler{}
	if a := findAssessment(t, h.assess(rep), "cluster_status"); a.Level != lvWarn {
		t.Fatalf("çok düğümlü kümede sarı durum warn olmalıydı, %q geldi", a.Level)
	}
}

func TestAssess_KuyrukBirikmesi(t *testing.T) {
	rep := saglikliRapor()
	rep.Pipeline.QueueDepth = 25000
	rep.Pipeline.ThroughputAvg1h = 50
	rep.Pipeline.BacklogETASec = 500

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "queue_backlog")
	if a.Level != lvCritical {
		t.Fatalf("25.000 kuyrukta critical bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Metric, "25.000") {
		t.Errorf("metrik binlik ayraçla kuyruğu göstermeliydi: %s", a.Metric)
	}
}

func TestAssess_KuyrukBuyumeEgilimi(t *testing.T) {
	rep := saglikliRapor()
	rep.Pipeline.QueueDepth = 1200
	rep.Pipeline.QueueSlopePerSec = 0.6

	h := &PerformanceHandler{}
	if a := findAssessment(t, h.assess(rep), "queue_backlog"); a.Level != lvWarn {
		t.Fatalf("büyüyen kuyrukta warn bekleniyordu, %q geldi", a.Level)
	}
}

func TestAssess_RedisEvictionKritik(t *testing.T) {
	rep := saglikliRapor()
	rep.Redis.EvictedKeys = 42

	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "redis_evict")
	if a.Level != lvCritical {
		t.Fatalf("eviction critical olmalıydı, %q geldi", a.Level)
	}
}

func TestAssess_DiskFloodEsigi(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch.Nodes = []search.NodeStat{{
		Name: "os-1", DiskTotalBytes: 100 << 30, DiskFreeBytes: 2 << 30,
		DiskUsedPercent: 98, Watermark: "flood", HeapMaxBytes: 4 << 30, HeapUsedPercent: 30,
	}}
	h := &PerformanceHandler{}
	a := findAssessment(t, h.assess(rep), "disk_watermark")
	if a.Level != lvCritical {
		t.Fatalf("flood eşiğinde critical bekleniyordu, %q geldi", a.Level)
	}
	if !strings.Contains(a.Finding, "SALT OKUNUR") {
		t.Errorf("bulgu salt-okunur sonucunu belirtmeliydi: %s", a.Finding)
	}
}

func TestAssess_KritikBulgularUsteSiralanir(t *testing.T) {
	rep := saglikliRapor()
	rep.Redis.EvictedKeys = 5          // critical
	rep.Postgres.CacheHitPct = 80      // warn
	rep.Pipeline.QueueDepth = 2        // ok
	h := &PerformanceHandler{}
	as := h.assess(rep)
	if len(as) < 2 {
		t.Fatal("en az iki değerlendirme bekleniyordu")
	}
	for i := 1; i < len(as); i++ {
		if levelRank(as[i].Level) > levelRank(as[i-1].Level) {
			t.Fatalf("sıralama bozuk: %d. (%s) %d. (%s) sonrasında", i, as[i].Level, i-1, as[i-1].Level)
		}
	}
	if as[0].Level != lvCritical {
		t.Errorf("ilk sırada critical bekleniyordu, %q geldi", as[0].Level)
	}
}

func TestAssess_OpenSearchKapaliyken(t *testing.T) {
	rep := saglikliRapor()
	rep.OpenSearch = openSearchSection{Enabled: false, LoadLevel: "kapali"}

	h := &PerformanceHandler{}
	as := h.assess(rep)
	if a := findAssessment(t, as, "opensearch_status"); a.Level != lvInfo {
		t.Errorf("kapalı OpenSearch bir hata değil, info olmalı: %q", a.Level)
	}
	if a := findAssessment(t, as, "filebeat_verdict"); a.Level != lvOK {
		t.Errorf("OpenSearch kapalıyken Filebeat de gereksiz: %q", a.Level)
	}
	if worstLevel(as) == lvCritical {
		t.Error("OpenSearch kapalı olması sistemi kritik yapmamalı")
	}
}

func TestOpenSearchLoadLevel(t *testing.T) {
	bosta := search.Telemetry{Reachable: true, Nodes: []search.NodeStat{{HeapUsedPercent: 20, CPUPercent: 5}}}
	if got := openSearchLoadLevel(bosta, 2); got != "bosta" {
		t.Errorf("boşta küme için 'bosta' bekleniyordu, %q geldi", got)
	}

	zorlanan := search.Telemetry{Reachable: true, Nodes: []search.NodeStat{{HeapUsedPercent: 88, CPUPercent: 90, WriteRejected: 5}}}
	if got := openSearchLoadLevel(zorlanan, 150); got != "kritik" {
		t.Errorf("zorlanan küme için 'kritik' bekleniyordu, %q geldi", got)
	}

	kapali := search.Telemetry{Reachable: false}
	if got := openSearchLoadLevel(kapali, 0); got != "erisilemiyor" {
		t.Errorf("erişilemeyen küme için 'erisilemiyor' bekleniyordu, %q geldi", got)
	}
}

func TestDaysToShardFull(t *testing.T) {
	tel := search.Telemetry{
		Reachable: true,
		Shard:     search.ShardCapacity{ShardCount: 1, BytesPerShard: 0, BytesPerDoc: 1000},
	}
	// Günde 86400 olay × 1000 bayt = 86,4 MB/gün → 50 GiB'a ~621 gün.
	got := daysToShardFull(tel, 1)
	if got < 600 || got > 640 {
		t.Errorf("~621 gün bekleniyordu, %.1f geldi", got)
	}

	// Olay akışı yoksa projeksiyon yapılmaz.
	if got := daysToShardFull(tel, 0); got != 0 {
		t.Errorf("akış yokken 0 bekleniyordu, %.1f geldi", got)
	}
	// Shard zaten dolmuşsa 0.
	dolu := search.Telemetry{Reachable: true, Shard: search.ShardCapacity{ShardCount: 1, BytesPerShard: search.ShardSizeSoftLimit + 1, BytesPerDoc: 1000}}
	if got := daysToShardFull(dolu, 1); got != 0 {
		t.Errorf("dolu shard için 0 bekleniyordu, %.1f geldi", got)
	}
}

func TestFmtBytes(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1536, "1.5 KB"},
		{5 << 20, "5.0 MB"},
		{2 << 30, "2.0 GB"},
		{3 << 40, "3.0 TB"},
	}
	for _, c := range cases {
		if got := fmtBytes(c.in); got != c.want {
			t.Errorf("fmtBytes(%d) = %q, beklenen %q", c.in, got, c.want)
		}
	}
}

func TestFmtInt(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0"},
		{5, "5"},
		{999, "999"},
		{1000, "1.000"},
		{1234567, "1.234.567"},
		{-4200, "-4.200"},
	}
	for _, c := range cases {
		if got := fmtInt(c.in); got != c.want {
			t.Errorf("fmtInt(%d) = %q, beklenen %q", c.in, got, c.want)
		}
	}
}

func TestFmtDuration(t *testing.T) {
	cases := []struct {
		in   float64
		want string
	}{
		{0, "-"},
		{-5, "-"},
		{30, "30 sn"},
		{600, "10 dk"},
		{7200, "2.0 saat"},
		{172800, "2.0 gün"},
	}
	for _, c := range cases {
		if got := fmtDuration(c.in); got != c.want {
			t.Errorf("fmtDuration(%v) = %q, beklenen %q", c.in, got, c.want)
		}
	}
}

func TestParseRedisInfo(t *testing.T) {
	raw := "# Memory\r\nused_memory:1048576\r\nmaxmemory:0\r\nmem_fragmentation_ratio:1.42\r\n\r\n# Stats\r\nkeyspace_hits:900\r\nkeyspace_misses:100\r\n"
	f := parseRedisInfo(raw)
	if got := f.i64("used_memory"); got != 1048576 {
		t.Errorf("used_memory 1048576 bekleniyordu, %d geldi", got)
	}
	if got := f.f64("mem_fragmentation_ratio"); got < 1.41 || got > 1.43 {
		t.Errorf("fragmentasyon 1.42 bekleniyordu, %v geldi", got)
	}
	if got := f.i64("olmayan_alan"); got != 0 {
		t.Errorf("olmayan alan 0 dönmeliydi, %d geldi", got)
	}
}

func TestCapitalizeTR(t *testing.T) {
	cases := map[string]string{
		"":          "",
		"istanbul":  "İstanbul",
		"ısı":       "Isı",
		"şu an":     "Şu an",
		"bu sunucu": "Bu sunucu",
	}
	for in, want := range cases {
		if got := capitalizeTR(in); got != want {
			t.Errorf("capitalizeTR(%q) = %q, beklenen %q", in, got, want)
		}
	}
}
