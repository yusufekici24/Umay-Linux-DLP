package api

import (
	"fmt"
	"math"

	"github.com/linuxdlp/server/internal/search"
)

// Değerlendirme motoru: ham metrikleri operatörün karar verebileceği
// cümlelere çevirir. Her kural bir bulgu (ne oluyor) ve bir eylem (ne yapmalı)
// üretir; seviye ok < info < warn < critical sırasıyla ağırlaşır.
//
// Metinler bilinçli olarak Türkçe ve ürün diline uygun; panel bunları olduğu
// gibi gösterir, çeviri katmanı yoktur (bkz. i18n ertelemesi).

const (
	lvOK       = "ok"
	lvInfo     = "info"
	lvWarn     = "warn"
	lvCritical = "critical"
)

func levelRank(l string) int {
	switch l {
	case lvCritical:
		return 3
	case lvWarn:
		return 2
	case lvInfo:
		return 1
	default:
		return 0
	}
}

func worstLevel(as []assessment) string {
	worst := lvOK
	for _, a := range as {
		if levelRank(a.Level) > levelRank(worst) {
			worst = a.Level
		}
	}
	return worst
}

func (h *PerformanceHandler) assess(rep performanceReport) []assessment {
	out := make([]assessment, 0, 16)
	out = append(out, assessPipeline(rep)...)
	out = append(out, assessOpenSearch(rep)...)
	out = append(out, assessIndexingLoss(rep))
	out = append(out, assessRetentionDrift(rep))
	out = append(out, assessFilebeat(rep))
	out = append(out, assessPostgres(rep)...)
	out = append(out, assessRedis(rep)...)

	// En kritik bulgular üste gelsin; eşitlikte eklenme sırası korunur.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && levelRank(out[j].Level) > levelRank(out[j-1].Level); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// --- Boru hattı ---

func assessPipeline(rep performanceReport) []assessment {
	p := rep.Pipeline
	out := []assessment{}

	// Kuyruk birikmesi
	switch {
	case p.QueueDepth > 10000:
		out = append(out, assessment{
			ID: "queue_backlog", Level: lvCritical, Area: "pipeline",
			Title:   "Olay kuyruğu kritik seviyede birikti",
			Finding: fmt.Sprintf("Redis kuyruğunda %s olay bekliyor; worker havuzu (%d worker) gelen hıza yetişemiyor.", fmtInt(p.QueueDepth), p.Workers),
			Action:  "Worker sayısını (WORKER_COUNT) artırın veya PostgreSQL yazma gecikmesini inceleyin. Kuyruk büyümeye devam ederse Redis belleği dolar ve olaylar düşmeye başlar.",
			Metric:  fmt.Sprintf("kuyruk=%s · işleme=%.1f olay/sn · tahmini erime=%s", fmtInt(p.QueueDepth), p.ThroughputAvg1h, fmtDuration(p.BacklogETASec)),
		})
	case p.QueueDepth > 500 && p.QueueSlopePerSec > 0.2:
		out = append(out, assessment{
			ID: "queue_backlog", Level: lvWarn, Area: "pipeline",
			Title:   "Olay kuyruğu büyüyor",
			Finding: fmt.Sprintf("Kuyruk %s olayda ve son bir saatte saniyede %.2f olay artıyor. Bu eğilim sürerse birikme kalıcı hâle gelir.", fmtInt(p.QueueDepth), p.QueueSlopePerSec),
			Action:  "Worker sayısını artırmayı değerlendirin; artış geçiciyse (toplu tarama, yeni ajan dalgası) kuyruğun erimesini izleyin.",
			Metric:  fmt.Sprintf("eğim=+%.2f olay/sn · tahmini erime=%s", p.QueueSlopePerSec, fmtDuration(p.BacklogETASec)),
		})
	default:
		out = append(out, assessment{
			ID: "queue_backlog", Level: lvOK, Area: "pipeline",
			Title:   "Olay kuyruğu sağlıklı",
			Finding: fmt.Sprintf("Kuyrukta %s olay var, worker havuzu gelen yükü karşılıyor.", fmtInt(p.QueueDepth)),
			Action:  "Ek işlem gerekmiyor.",
			Metric:  fmt.Sprintf("%d worker · %.1f olay/sn (tepe %.1f)", p.Workers, p.ThroughputAvg1h, p.ThroughputPeak1h),
		})
	}

	// Dead-letter
	if p.DeadLetter > 0 {
		lvl := lvWarn
		if p.DeadLetter > 1000 {
			lvl = lvCritical
		}
		out = append(out, assessment{
			ID: "dead_letter", Level: lvl, Area: "pipeline",
			Title:   "İşlenemeyen olaylar var",
			Finding: fmt.Sprintf("%s olay üç denemeye rağmen kaydedilemedi ve dead-letter kuyruğuna alındı. Bu olaylar panelde ve raporlarda görünmez.", fmtInt(p.DeadLetter)),
			Action:  "Sunucu loglarından hata nedenini bulun (genellikle PostgreSQL kesintisi veya şema hatası); giderdikten sonra Sistem Sağlığı ekranından yeniden kuyruğa alın.",
			Metric:  fmt.Sprintf("dead-letter=%s · toplam hata=%s · yeniden deneme=%s", fmtInt(p.DeadLetter), fmtInt(p.FailedTotal), fmtInt(p.RetriedTotal)),
		})
	}

	// Kapasite başlığı: gelen hız ile işlenen hız birbirini tutuyor mu?
	in := rep.Ingest.EPS5m
	if in > 0.05 || p.ThroughputAvg1h > 0.05 {
		headroom := ""
		if p.ThroughputPeak1h > 0 && in > 0 {
			headroom = fmt.Sprintf(" Tepe işleme hızı %.1f olay/sn ölçüldü.", p.ThroughputPeak1h)
		}
		out = append(out, assessment{
			ID: "ingest_rate", Level: lvInfo, Area: "pipeline",
			Title:   "Olay giriş hızı",
			Finding: fmt.Sprintf("Son 5 dakikada saniyede %.2f, son 24 saatte ortalama %.2f olay alındı. %d aktif ajan başına günde %.0f olay düşüyor.%s", in, rep.Ingest.EPS24h, rep.Ingest.ActiveAgents, rep.Ingest.PerAgentDay, headroom),
			Action:  "Ajan başına günlük olay sayısı beklenenden yüksekse politika kurallarını daraltın; gereksiz log seviyesindeki kurallar hem depolamayı hem indeksi şişirir.",
			Metric:  fmt.Sprintf("5dk=%s · 1sa=%s · 24sa=%s olay", fmtInt(rep.Ingest.Events5m), fmtInt(rep.Ingest.Events1h), fmtInt(rep.Ingest.Events24h)),
		})
	}
	return out
}

// --- OpenSearch ---

func assessOpenSearch(rep performanceReport) []assessment {
	os := rep.OpenSearch
	out := []assessment{}

	if !os.Enabled {
		return append(out, assessment{
			ID: "opensearch_status", Level: lvInfo, Area: "opensearch",
			Title:   "OpenSearch yapılandırılmamış",
			Finding: "OPENSEARCH_URL tanımlı değil. Olaylar yalnızca PostgreSQL'e yazılıyor; tam metin arama ekranı ve detay içinde arama devre dışı.",
			Action:  "Arama ihtiyacınız yoksa bu bir eksiklik değildir — PostgreSQL tüm olayları tutuyor, raporlar ve filtreler çalışıyor. Tam metin arama isteniyorsa OpenSearch'ü etkinleştirin.",
		})
	}
	if !os.Reachable {
		return append(out, assessment{
			ID: "opensearch_status", Level: lvCritical, Area: "opensearch",
			Title:   "OpenSearch'e erişilemiyor",
			Finding: fmt.Sprintf("Küme sorgusu başarısız: %s. Olaylar PostgreSQL'e yazılmaya devam ediyor (veri kaybı yok) ancak indekslenmiyor — bu süre boyunca gelen olaylar aranamaz.", os.Error),
			Action:  "OpenSearch servisini ve ağ/sertifika ayarlarını kontrol edin. Servis geri geldiğinde ARADAKİ olaylar kendiliğinden indekslenmez; yeniden indeksleme gerekir.",
		})
	}

	// Küme durumu
	switch os.Cluster.Status {
	case "red":
		out = append(out, assessment{
			ID: "cluster_status", Level: lvCritical, Area: "opensearch",
			Title:   "Küme durumu KIRMIZI",
			Finding: fmt.Sprintf("En az bir primary shard atanmamış durumda (%d atanmamış shard). Verinin bir kısmı okunamıyor ve yazma başarısız olabilir.", os.Cluster.UnassignedShards),
			Action:  "_cluster/allocation/explain çıktısıyla nedeni bulun; en sık sebepler disk watermark aşımı ve düğüm kaybıdır.",
			Metric:  fmt.Sprintf("aktif shard %%%.1f · %d düğüm", os.Cluster.ActiveShardsPercent, os.Cluster.Nodes),
		})
	case "yellow":
		lvl := lvWarn
		action := "Replika sayısını düşürün ya da kümeye ikinci bir veri düğümü ekleyin."
		// Tek düğümlü kurulumda sarı, replika>0 ise kaçınılmazdır ve normaldir.
		if os.Cluster.Nodes <= 1 && os.Index.Replicas > 0 {
			lvl = lvInfo
			action = "Tek düğümlü kurulumda replika atanamayacağı için sarı durum beklenen davranıştır. Replikayı 0 yapmak durumu yeşile çevirir."
		}
		out = append(out, assessment{
			ID: "cluster_status", Level: lvl, Area: "opensearch",
			Title:   "Küme durumu SARI",
			Finding: fmt.Sprintf("Tüm primary shard'lar atanmış ancak %d replika shard atanamadı. Arama ve yazma çalışır, düğüm kaybında veri kaybı riski vardır.", os.Cluster.UnassignedShards),
			Action:  action,
			Metric:  fmt.Sprintf("%d düğüm · %d aktif shard · %d atanmamış", os.Cluster.Nodes, os.Cluster.ActiveShards, os.Cluster.UnassignedShards),
		})
	default:
		out = append(out, assessment{
			ID: "cluster_status", Level: lvOK, Area: "opensearch",
			Title:   "Küme durumu YEŞİL",
			Finding: fmt.Sprintf("%d düğüm, %d aktif shard; tüm primary ve replika shard'lar atanmış.", os.Cluster.Nodes, os.Cluster.ActiveShards),
			Action:  "Ek işlem gerekmiyor.",
		})
	}

	// Shard doluluğu — "shard'lar dolu mu?" sorusunun doğrudan cevabı
	out = append(out, assessShardFill(os))

	// Replika yokluğu
	if os.Index.Exists && os.Index.Replicas == 0 {
		lvl := lvInfo
		finding := fmt.Sprintf("'%s' indeksi %d shard, 0 replika ile oluşturulmuş. Arama indeksinin tek kopyası var; düğüm veya disk kaybında indeks tamamen gider.", os.IndexName, os.Index.PrimaryShards)
		action := "Olayların aslı PostgreSQL'de durduğu için bu veri kaybı DEĞİL, yeniden indeksleme maliyetidir. Çok düğümlü kuruluma geçtiğinizde replika sayısını 1'e çekin."
		if os.Cluster.DataNodes > 1 {
			lvl = lvWarn
			action = "Kümede birden fazla veri düğümü var ama replika tanımlı değil — dayanıklılık boşuna kullanılmıyor. Replika sayısını 1'e çıkarın."
		}
		out = append(out, assessment{
			ID: "shard_replica", Level: lvl, Area: "opensearch",
			Title: "Arama indeksinde replika yok", Finding: finding, Action: action,
			Metric: fmt.Sprintf("pri=%d · rep=%d · veri düğümü=%d", os.Index.PrimaryShards, os.Index.Replicas, os.Cluster.DataNodes),
		})
	}

	// Disk watermark
	if a, ok := assessDisk(os.Nodes); ok {
		out = append(out, a)
	}
	// JVM heap
	if a, ok := assessHeap(os.Nodes); ok {
		out = append(out, a)
	}
	// Yazma havuzu reddi
	if a, ok := assessRejections(os.Nodes); ok {
		out = append(out, a)
	}
	// Yoğunluk özeti
	out = append(out, assessLoad(os))
	return out
}

func assessShardFill(os openSearchSection) assessment {
	if !os.Index.Exists {
		return assessment{
			ID: "shard_fill", Level: lvInfo, Area: "opensearch",
			Title:   "Arama indeksi henüz oluşmamış",
			Finding: fmt.Sprintf("'%s' indeksi kümede bulunamadı. İlk olay indekslendiğinde otomatik oluşturulur.", os.IndexName),
			Action:  "Olay akışı olduğu hâlde indeks oluşmuyorsa OpenSearch kimlik bilgilerini ve yazma yetkisini kontrol edin.",
		}
	}
	sh := os.Shard
	proj := ""
	if os.DaysToFull > 0 {
		proj = fmt.Sprintf(" Mevcut olay hızıyla 50 GB sınırına yaklaşık %.0f gün kaldı.", os.DaysToFull)
	}
	metric := fmt.Sprintf("shard başına %s / %s (%%%.1f) · %s belge (%%%.4f) · belge başına %s",
		fmtBytes(sh.BytesPerShard), fmtBytes(search.ShardSizeSoftLimit), sh.SizePercent,
		fmtInt(sh.DocsPerShard), sh.DocsPercent, fmtBytes(sh.BytesPerDoc))

	switch sh.Verdict {
	case "critical":
		return assessment{
			ID: "shard_fill", Level: lvCritical, Area: "opensearch",
			Title:   "Shard doluluk sınırında",
			Finding: fmt.Sprintf("Shard başına %s veri var; önerilen 50 GB üst sınırın %%%.0f'ine ulaşıldı. Bu noktadan sonra sorgu gecikmesi ve merge maliyeti hızla artar.%s", fmtBytes(sh.BytesPerShard), sh.FillPercent, proj),
			Action:  "Zaman bazlı indeks + rollover'a geçin (linuxdlp-events-000001 gibi) veya shard sayısını artırıp yeniden indeksleyin. Saklama süresini OpenSearch'e de uygulamak indeksi kalıcı olarak küçültür.",
			Metric:  metric,
		}
	case "watch":
		return assessment{
			ID: "shard_fill", Level: lvWarn, Area: "opensearch",
			Title:   "Shard doluluğu izlenmeli",
			Finding: fmt.Sprintf("Shard başına %s veri düşüyor — önerilen 50 GB sınırın %%%.0f'i.%s", fmtBytes(sh.BytesPerShard), sh.FillPercent, proj),
			Action:  "Rollover planı yapın; sınıra ulaşmadan geçiş yapmak, dolmuş indeksi yeniden indekslemekten çok daha ucuzdur.",
			Metric:  metric,
		}
	default:
		return assessment{
			ID: "shard_fill", Level: lvOK, Area: "opensearch",
			Title:   "Shard'larda yer bol",
			Finding: fmt.Sprintf("Shard başına %s veri ve %s belge var; hem 50 GB boyut önerisinin hem de shard başına 2,1 milyar belge sert sınırının çok altındasınız.%s", fmtBytes(sh.BytesPerShard), fmtInt(sh.DocsPerShard), proj),
			Action:  "Ek işlem gerekmiyor. Doluluk %60'a yaklaştığında rollover planlayın.",
			Metric:  metric,
		}
	}
}

func assessDisk(nodes []search.NodeStat) (assessment, bool) {
	worst := search.NodeStat{}
	found := false
	for _, n := range nodes {
		if !found || n.DiskUsedPercent > worst.DiskUsedPercent {
			worst, found = n, true
		}
	}
	if !found || worst.DiskTotalBytes == 0 {
		return assessment{}, false
	}
	base := fmt.Sprintf("%s düğümünde disk %%%.1f dolu (%s boş).", worst.Name, worst.DiskUsedPercent, fmtBytes(worst.DiskFreeBytes))
	switch worst.Watermark {
	case "flood":
		return assessment{
			ID: "disk_watermark", Level: lvCritical, Area: "opensearch",
			Title:   "Disk taşma eşiği aşıldı",
			Finding: base + " OpenSearch bu eşikte (%95) indeksleri SALT OKUNUR yapar — yeni olaylar indekslenemez.",
			Action:  "Derhal yer açın (eski indeksleri silin/rollover yapın), ardından index.blocks.read_only_allow_delete ayarını temizleyin.",
			Metric:  fmt.Sprintf("%%%.1f kullanım · flood eşiği %%95", worst.DiskUsedPercent),
		}, true
	case "high":
		return assessment{
			ID: "disk_watermark", Level: lvWarn, Area: "opensearch",
			Title:   "Disk yüksek eşiği aşıldı",
			Finding: base + " Bu eşikte (%90) küme bu düğüme yeni shard atamaz ve mevcut shard'ları taşımaya çalışır.",
			Action:  "Saklama süresini OpenSearch'e uygulayın veya disk kapasitesini artırın. %95'e ulaşırsa indeksleme tamamen durur.",
			Metric:  fmt.Sprintf("%%%.1f kullanım · yüksek eşik %%90", worst.DiskUsedPercent),
		}, true
	case "low":
		return assessment{
			ID: "disk_watermark", Level: lvInfo, Area: "opensearch",
			Title:   "Disk düşük eşiği aşıldı",
			Finding: base + " %85 eşiği geçildi; küme yeni shard yerleşimlerinde bu düğümü tercih etmemeye başlar.",
			Action:  "Disk büyümesini izleyin ve saklama politikasını gözden geçirin.",
			Metric:  fmt.Sprintf("%%%.1f kullanım · düşük eşik %%85", worst.DiskUsedPercent),
		}, true
	}
	return assessment{
		ID: "disk_watermark", Level: lvOK, Area: "opensearch",
		Title:   "Disk kullanımı normal",
		Finding: base + " Tüm watermark eşiklerinin altında.",
		Action:  "Ek işlem gerekmiyor.",
		Metric:  fmt.Sprintf("%%%.1f kullanım · %s toplam", worst.DiskUsedPercent, fmtBytes(worst.DiskTotalBytes)),
	}, true
}

func assessHeap(nodes []search.NodeStat) (assessment, bool) {
	worst := search.NodeStat{}
	found := false
	for _, n := range nodes {
		if !found || n.HeapUsedPercent > worst.HeapUsedPercent {
			worst, found = n, true
		}
	}
	if !found || worst.HeapMaxBytes == 0 {
		return assessment{}, false
	}
	metric := fmt.Sprintf("%s / %s (%%%d) · eski nesil GC %s kez",
		fmtBytes(worst.HeapUsedBytes), fmtBytes(worst.HeapMaxBytes), worst.HeapUsedPercent, fmtInt(worst.OldGCCount))
	switch {
	case worst.HeapUsedPercent >= 85:
		return assessment{
			ID: "jvm_heap", Level: lvCritical, Area: "opensearch",
			Title:   "JVM heap baskısı kritik",
			Finding: fmt.Sprintf("%s düğümünde heap %%%d dolu. Bu seviyede eski nesil GC sıklaşır, indeksleme ve sorgu gecikmesi ciddi biçimde artar; düğüm yanıt vermeyi bırakabilir.", worst.Name, worst.HeapUsedPercent),
			Action:  "Heap boyutunu artırın (sunucu RAM'inin yarısı, en fazla 31 GB) veya shard/segment sayısını düşürün. Alan bazlı veri yapıları (fielddata, çok sayıda küçük shard) heap'i şişirir.",
			Metric:  metric,
		}, true
	case worst.HeapUsedPercent >= 75:
		return assessment{
			ID: "jvm_heap", Level: lvWarn, Area: "opensearch",
			Title:   "JVM heap baskısı yükseliyor",
			Finding: fmt.Sprintf("%s düğümünde heap %%%d seviyesinde. %%75 üzeri sürekli kalırsa GC duraklamaları görünür hâle gelir.", worst.Name, worst.HeapUsedPercent),
			Action:  "Yük artışı kalıcıysa heap'i büyütmeyi veya düğüm eklemeyi planlayın.",
			Metric:  metric,
		}, true
	}
	return assessment{
		ID: "jvm_heap", Level: lvOK, Area: "opensearch",
		Title:   "JVM heap rahat",
		Finding: fmt.Sprintf("En yüksek heap kullanımı %s düğümünde %%%d. Bellek baskısı yok.", worst.Name, worst.HeapUsedPercent),
		Action:  "Ek işlem gerekmiyor.",
		Metric:  metric,
	}, true
}

func assessRejections(nodes []search.NodeStat) (assessment, bool) {
	var writeRej, searchRej, writeQueue int64
	for _, n := range nodes {
		writeRej += n.WriteRejected
		searchRej += n.SearchRejected
		writeQueue += n.WriteQueue
	}
	if writeRej == 0 && searchRej == 0 {
		return assessment{}, false
	}
	lvl := lvWarn
	if writeRej > 0 {
		lvl = lvCritical
	}
	return assessment{
		ID: "thread_pool_rejected", Level: lvl, Area: "opensearch",
		Title:   "OpenSearch istek reddediyor",
		Finding: fmt.Sprintf("Yazma havuzunda %s, arama havuzunda %s reddedilmiş istek sayılıyor. Reddedilen yazma isteği, o olayın indekslenmediği anlamına gelir — olay PostgreSQL'de vardır ama aranamaz.", fmtInt(writeRej), fmtInt(searchRej)),
		Action:  "Küme kaynaklarını (CPU/heap) artırın veya indeksleme hızını düşürün. Bu sayaç sunucu açılışından beri kümülatiftir; artmaya devam edip etmediğini grafikten izleyin.",
		Metric:  fmt.Sprintf("yazma reddi=%s · arama reddi=%s · bekleyen yazma=%s", fmtInt(writeRej), fmtInt(searchRej), fmtInt(writeQueue)),
	}, true
}

func assessLoad(os openSearchSection) assessment {
	desc := map[string]string{
		"bosta": "neredeyse boşta", "dusuk": "düşük yükte", "orta": "orta yükte",
		"yuksek": "yüksek yükte", "kritik": "kritik yükte",
	}[os.LoadLevel]
	if desc == "" {
		desc = "belirsiz yükte"
	}
	lvl := lvInfo
	action := "Yük seviyesi kaynak planlaması için referanstır; kapasite kararlarını tepe değerlere göre verin."
	switch os.LoadLevel {
	case "yuksek":
		lvl = lvWarn
		action = "Tepe saatlerde kaynak sınırına yaklaşılıyor. Olay hacmi artacaksa düğüm/heap eklemeyi planlayın."
	case "kritik":
		lvl = lvCritical
		action = "Küme mevcut yükü zorlanarak karşılıyor. Kaynak ekleyin veya politika kurallarını daraltarak olay hacmini düşürün."
	case "bosta":
		action = "Küme neredeyse boşta. Bu ölçekte OpenSearch'ün tek düğümlü kalması yeterlidir; ek düğüm maliyeti karşılığını vermez."
	}
	return assessment{
		ID: "opensearch_load", Level: lvl, Area: "opensearch",
		Title:   "OpenSearch yoğunluğu: " + desc,
		Finding: fmt.Sprintf("Saniyede %.1f belge indeksleniyor (son bir saatteki tepe %.1f/sn), indeksleme gecikmesi %.1f ms. Arama tarafında saniyede %.2f sorgu, %.1f ms gecikme ölçüldü.", os.IndexPerSec, os.PeakIndex1h, os.IndexLatMs, os.QueryPerSec, os.QueryLatMs),
		Action:  action,
		Metric:  fmt.Sprintf("%s belge · %s indeks boyutu · %s segment", fmtInt(os.Index.Docs), fmtBytes(os.Index.StoreBytes), fmtInt(os.Index.Segments)),
	}
}

// --- Mimari değerlendirmeler ---

// assessIndexingLoss OpenSearch'e yazılamamış olayları raporlar.
//
// İndeksleme hatası olayı düşürmez (aslı PostgreSQL'de) ve artık yutulmaz:
// olay kimliği yeniden deneme takvimine alınır, üstel geri çekilmeyle tekrar
// denenir. Bu yüzden değerlendirme "hata oldu mu?"dan çok "kurtarılamayan
// kaldı mı?" sorusuna bakar — bekleyen yeniden denemeler geçici bir durumdur.
func assessIndexingLoss(rep performanceReport) assessment {
	if !rep.OpenSearch.Enabled {
		return assessment{
			ID: "index_loss", Level: lvOK, Area: "mimari",
			Title:   "Arama indeksi kaybı yok",
			Finding: "OpenSearch kapalı olduğu için indeksleme kaybı söz konusu değil.",
			Action:  "Ek işlem gerekmiyor.",
		}
	}
	p := rep.Pipeline

	// Kalıcı kayıp: tüm denemeler tükendiği hâlde indekslenemeyenler.
	if p.IndexDeadDepth > 0 || p.IndexDeadTotal > 0 {
		lvl := lvWarn
		if p.IndexDeadDepth > 1000 {
			lvl = lvCritical
		}
		return assessment{
			ID: "index_loss", Level: lvl, Area: "mimari",
			Title:   "Bazı olaylar tüm denemelere rağmen indekslenemedi",
			Finding: fmt.Sprintf("%s olay %d denemenin ardından arama indeksine yazılamadı ve index dead-letter'a alındı. Olaylar kaybolmadı — PostgreSQL'de duruyor, panelde ve raporlarda görünüyor — ancak Arama ekranında bulunamazlar.", fmtInt(p.IndexDeadDepth), 6),
			Action:  "Kök nedeni giderin (küme erişimi, disk watermark, yazma reddi), ardından bu olayları yeniden kuyruğa alın. Kalıcı hata alan tek tük belge varsa alan eşleşmesi (mapping) çakışması olabilir.",
			Metric:  fmt.Sprintf("dead-letter=%s · toplam=%s · kapsama %%%.2f", fmtInt(p.IndexDeadDepth), fmtInt(p.IndexDeadTotal), rep.OpenSearch.Drift.CoveragePct),
		}
	}

	// Geçici durum: yeniden denemeler kuyrukta bekliyor.
	if p.IndexRetryDepth > 0 {
		return assessment{
			ID: "index_loss", Level: lvInfo, Area: "mimari",
			Title:   "İndeksleme yeniden denemeleri sürüyor",
			Finding: fmt.Sprintf("%s olay ilk denemede indekslenemedi ve yeniden deneme takvimine alındı (30 sn'den başlayıp 30 dakikaya kadar açılan aralıklarla). Bu olaylar PostgreSQL'de duruyor; deneme başarılı olunca aramada da görünürler.", fmtInt(p.IndexRetryDepth)),
			Action:  "Sayı erimiyorsa OpenSearch tarafına bakın (erişim, disk watermark, yazma reddi). Eriyorsa işlem gerekmiyor.",
			Metric:  fmt.Sprintf("bekleyen=%s · kurtarılan=%s · ilk deneme hatası=%s", fmtInt(p.IndexRetryDepth), fmtInt(p.IndexRecovered), fmtInt(p.IndexFailedTotal)),
		}
	}

	if p.IndexFailedTotal > 0 {
		return assessment{
			ID: "index_loss", Level: lvOK, Area: "mimari",
			Title:   "İndeksleme hataları kurtarıldı",
			Finding: fmt.Sprintf("Sunucu açılışından beri %s olay ilk denemede indekslenemedi, ancak %s tanesi yeniden denemeyle indekse alındı. Şu an bekleyen veya kalıcı olarak başarısız olan olay yok.", fmtInt(p.IndexFailedTotal), fmtInt(p.IndexRecovered)),
			Action:  "Ek işlem gerekmiyor. Hata sayısı sürekli artıyorsa küme kaynaklarını gözden geçirin.",
			Metric:  fmt.Sprintf("kapsama %%%.2f · indekslenen=%s · kurtarılan=%s", rep.OpenSearch.Drift.CoveragePct, fmtInt(p.IndexedTotal), fmtInt(p.IndexRecovered)),
		}
	}

	// Sayaçlar temiz ama indekste eksik belge var: bu sunucu açılmadan önceki
	// bir dönemde (ör. yeniden deneme akışı yokken) kayıp yaşanmış olabilir.
	if rep.OpenSearch.Drift.MissingInOS > 0 {
		return assessment{
			ID: "index_loss", Level: lvWarn, Area: "mimari",
			Title:   "İndekste geçmişten kalan eksik var",
			Finding: fmt.Sprintf("Bu sunucu çalıştığından beri indeksleme hatası yok, ancak PostgreSQL'de %s olay varken indekste %s belge bulunuyor (%s eksik). Fark büyük olasılıkla daha önceki bir OpenSearch kesintisinden kalmıştır.", fmtInt(rep.OpenSearch.Drift.PGEvents), fmtInt(rep.OpenSearch.Drift.OSDocs), fmtInt(rep.OpenSearch.Drift.MissingInOS)),
			Action:  "Eksik dönemi PostgreSQL'den yeniden indeksleyin. Bundan sonraki kesintilerde yeniden deneme akışı devreye girdiği için fark kendiliğinden kapanacaktır.",
			Metric:  fmt.Sprintf("kapsama %%%.2f · eksik=%s", rep.OpenSearch.Drift.CoveragePct, fmtInt(rep.OpenSearch.Drift.MissingInOS)),
		}
	}

	return assessment{
		ID: "index_loss", Level: lvOK, Area: "mimari",
		Title:   "Arama indeksi eksiksiz",
		Finding: fmt.Sprintf("Sunucu açılışından bu yana %s olay indekslendi, indeksleme hatası yok. PostgreSQL'deki %s olayın tamamı arama indeksinde karşılanıyor.", fmtInt(p.IndexedTotal), fmtInt(rep.OpenSearch.Drift.PGEvents)),
		Action:  "Ek işlem gerekmiyor.",
		Metric:  fmt.Sprintf("kapsama %%%.2f · indekslenen=%s · hata=0", rep.OpenSearch.Drift.CoveragePct, fmtInt(p.IndexedTotal)),
	}
}

// assessRetentionDrift saklama süresinin arama indeksine de uygulandığını
// doğrular. Süpürücü artık aynı kesim tarihini OpenSearch'e de uyguluyor;
// kalıcı bir fark, süpürmenin başarısız olduğunu gösterir.
func assessRetentionDrift(rep performanceReport) assessment {
	d := rep.OpenSearch.Drift
	if !rep.OpenSearch.Enabled || !rep.OpenSearch.Reachable {
		return assessment{
			ID: "retention_opensearch", Level: lvOK, Area: "mimari",
			Title:   "Saklama süresi yalnızca PostgreSQL'de uygulanıyor",
			Finding: "OpenSearch devrede olmadığı için saklama farkı oluşmuyor.",
			Action:  "Ek işlem gerekmiyor.",
		}
	}
	retention := "tanımlı değil"
	if d.RetentionDay > 0 {
		retention = fmt.Sprintf("%d gün", d.RetentionDay)
	}
	if d.StaleInOS == 0 {
		return assessment{
			ID: "retention_opensearch", Level: lvOK, Area: "mimari",
			Title:   "Saklama süresi arama indeksine de uygulanıyor",
			Finding: fmt.Sprintf("Süpürücü (%s) süresi dolan olayları hem PostgreSQL'den hem OpenSearch indeksinden siliyor; indekste fazladan belge birikmemiş. İmha edilen veriye arama üzerinden erişim kalmıyor (ISO 27001 A.5.33).", retention),
			Action:  "Ek işlem gerekmiyor.",
			Metric:  fmt.Sprintf("saklama=%s · PG=%s olay · OS=%s belge", retention, fmtInt(d.PGEvents), fmtInt(d.OSDocs)),
		}
	}
	// Süpürme 12 saatte bir çalışır; iki tur arasında bir miktar fark normaldir.
	// Kalıcı ve büyük fark, silmenin başarısız olduğunu gösterir.
	lvl := lvInfo
	title := "İndekste süpürülmeyi bekleyen belge var"
	action := "Süpürme 12 saatte bir çalışır; fark bir sonraki turda kapanır. Kapanmıyorsa sunucu loglarında \"arama indeksinde saklama temizliği başarısız\" satırını arayın."
	if d.PGEvents > 0 && float64(d.StaleInOS)/float64(d.PGEvents) > 0.5 {
		lvl = lvWarn
		title = "Silinmiş olaylar arama indeksinde birikiyor"
		action = "Fark büyük: süpürme muhtemelen başarısız oluyor. OpenSearch'te silme yetkisini ve disk watermark durumunu kontrol edin (flood eşiğinde indeks salt-okunur olur ve silme de reddedilir)."
	}
	return assessment{
		ID: "retention_opensearch", Level: lvl, Area: "mimari",
		Title:   title,
		Finding: fmt.Sprintf("OpenSearch'te %s belge, PostgreSQL'de %s olay var — aradaki %s belge, saklama süresi (%s) dolduğu için veritabanından silinmiş ama henüz indeksten silinmemiş kayıtlardır.", fmtInt(d.OSDocs), fmtInt(d.PGEvents), fmtInt(d.StaleInOS), retention),
		Action:  action,
		Metric:  fmt.Sprintf("fazla belge=%s · yaklaşık %s alan", fmtInt(d.StaleInOS), fmtBytes(d.StaleInOS*rep.OpenSearch.Shard.BytesPerDoc)),
	}
}

// assessFilebeat "Filebeat kullanmaya gerek var mı?" sorusuna mevcut mimari ve
// ölçümlerle cevap verir.
func assessFilebeat(rep performanceReport) assessment {
	const pipelineDesc = "Bu üründe olay hattı şöyle: ajan olayı HTTPS ile /api/v1/events ucuna gönderir → sunucu Redis kuyruğuna yazar → worker havuzu kuyruktan alıp PostgreSQL'e (kaynak doğruluk) ve OpenSearch'e (arama kopyası) yazar."

	if !rep.OpenSearch.Enabled {
		return assessment{
			ID: "filebeat_verdict", Level: lvOK, Area: "mimari",
			Title:   "Filebeat gerekmiyor",
			Finding: pipelineDesc + " OpenSearch kapalı olduğu için taşınacak bir indeksleme yükü de yok.",
			Action:  "Filebeat'i yalnızca sunucu/ajan SİSTEM loglarını (journald, nginx erişim logu) SIEM amacıyla toplamak isterseniz düşünün — bu, DLP olay hattından bağımsız bir kullanımdır.",
		}
	}

	p := rep.Pipeline
	const durability = " Filebeat'in işi diskteki log dosyalarını kuyruklayarak taşımaktır; bu hatta okunacak bir log dosyası yok, olaylar API üzerinden geliyor. Filebeat'in sağladığı dayanıklı tampon ve geri basınç rolünü Redis kuyruğu + processing listesi + dead-letter zaten karşılıyor; indeksleme tarafında da hatalar yeniden deneme takvimine alınıyor ve olayın aslı PostgreSQL'de kalıcı."

	if p.IndexDeadDepth == 0 {
		return assessment{
			ID: "filebeat_verdict", Level: lvOK, Area: "mimari",
			Title:   "Filebeat gerekmiyor",
			Finding: pipelineDesc + durability,
			Action:  "Araya Filebeat koymak bu mimaride bir katman fazlası olur. Filebeat/Data Prepper'ı yalnızca sistem loglarını (journald, nginx erişim logu) SIEM'e taşımak gibi ayrı bir ihtiyaç doğarsa değerlendirin.",
			Metric:  fmt.Sprintf("indekslenen=%s · kurtarılan=%s · kapsama %%%.2f", fmtInt(p.IndexedTotal), fmtInt(p.IndexRecovered), rep.OpenSearch.Drift.CoveragePct),
		}
	}

	return assessment{
		ID: "filebeat_verdict", Level: lvInfo, Area: "mimari",
		Title:   "Filebeat yine çözüm değil — sorun OpenSearch tarafında",
		Finding: fmt.Sprintf("%s%s Buna rağmen %s olay tüm denemeler tükendiği hâlde indekslenemedi. Filebeat araya girse de aynı OpenSearch'e yazacağı için reddedilen/başarısız yazmaları kendiliğinden çözmez.", pipelineDesc, durability, fmtInt(p.IndexDeadDepth)),
		Action:  "Filebeat yerine kök nedene bakın: küme erişimi, disk watermark (flood eşiğinde indeks salt-okunur olur), yazma havuzu reddi veya alan eşleşmesi çakışması. Neden giderildikten sonra bu olayları yeniden kuyruğa alın.",
		Metric:  fmt.Sprintf("index dead-letter=%s · ilk deneme hatası=%s · kurtarılan=%s", fmtInt(p.IndexDeadDepth), fmtInt(p.IndexFailedTotal), fmtInt(p.IndexRecovered)),
	}
}

// --- PostgreSQL / Redis ---

func assessPostgres(rep performanceReport) []assessment {
	pg := rep.Postgres
	out := []assessment{}

	if pg.CacheHitPct > 0 && pg.CacheHitPct < 95 {
		out = append(out, assessment{
			ID: "pg_cache", Level: lvWarn, Area: "postgres",
			Title:   "PostgreSQL önbellek isabet oranı düşük",
			Finding: fmt.Sprintf("Blok isabet oranı %%%.1f. %%99 altındaki değerler sorguların diskten okuduğunu gösterir; olay listeleri ve raporlar yavaşlar.", pg.CacheHitPct),
			Action:  "shared_buffers değerini artırın (sunucu RAM'inin ~%25'i) veya olay tablosunu saklama politikasıyla küçültün.",
			Metric:  fmt.Sprintf("isabet %%%.1f · veritabanı %s", pg.CacheHitPct, fmtBytes(pg.DatabaseBytes)),
		})
	}
	if pg.MaxConnections > 0 && float64(pg.Connections)/float64(pg.MaxConnections) > 0.8 {
		out = append(out, assessment{
			ID: "pg_conns", Level: lvWarn, Area: "postgres",
			Title:   "PostgreSQL bağlantı havuzu doluyor",
			Finding: fmt.Sprintf("%d/%d bağlantı kullanımda. Sınıra ulaşıldığında yeni istekler bağlantı alamaz.", pg.Connections, pg.MaxConnections),
			Action:  "max_connections değerini artırın veya bağlantı havuzu (PgBouncer) devreye alın.",
			Metric:  fmt.Sprintf("havuz: açık=%d kullanımda=%d boşta=%d bekleme=%s", pg.PoolOpen, pg.PoolInUse, pg.PoolIdle, fmtInt(pg.PoolWaitCount)),
		})
	}

	growth := ""
	if rep.Ingest.EPS24h > 0 && pg.BytesPerEvent > 0 {
		perDay := int64(rep.Ingest.EPS24h * 86400 * float64(pg.BytesPerEvent))
		growth = fmt.Sprintf(" Mevcut hızla günlük büyüme yaklaşık %s.", fmtBytes(perDay))
	}
	out = append(out, assessment{
		ID: "pg_size", Level: lvInfo, Area: "postgres",
		Title:   "Veritabanı boyutu ve büyüme",
		Finding: fmt.Sprintf("Veritabanı %s; bunun %s'i olay tablosu (%s satır), %s'i alarm tablosu. Olay başına ortalama %s yer kullanılıyor.%s", fmtBytes(pg.DatabaseBytes), fmtBytes(pg.EventsBytes), fmtInt(pg.EventsRows), fmtBytes(pg.AlertsBytes), fmtBytes(pg.BytesPerEvent), growth),
		Action:  "Büyüme hızı disk kapasitenizi zorluyorsa Ayarlar → saklama süresini kısaltın; süpürücü 12 saatte bir uygular.",
		Metric:  fmt.Sprintf("olay=%s satır · alarm=%s satır", fmtInt(pg.EventsRows), fmtInt(pg.AlertsRows)),
	})
	return out
}

func assessRedis(rep performanceReport) []assessment {
	r := rep.Redis
	if !r.Available {
		return nil
	}
	out := []assessment{}
	if r.EvictedKeys > 0 {
		out = append(out, assessment{
			ID: "redis_evict", Level: lvCritical, Area: "redis",
			Title:   "Redis anahtar düşürüyor",
			Finding: fmt.Sprintf("%s anahtar bellek sınırı nedeniyle silinmiş. Olay kuyruğu Redis'te tutulduğu için bu, İŞLENMEMİŞ OLAYLARIN KAYBI anlamına gelebilir.", fmtInt(r.EvictedKeys)),
			Action:  "maxmemory değerini artırın ve maxmemory-policy ayarını noeviction yapın; kuyruk barındıran bir Redis'te düşürme politikası veri kaybı üretir.",
			Metric:  fmt.Sprintf("kullanım %s / %s", fmtBytes(r.UsedMemoryBytes), fmtBytes(r.MaxMemoryBytes)),
		})
	}
	// Düşürme politikası kontrolü: eviction sayacı ancak veri kaybı YAŞANDIKTAN
	// sonra artar. Yanlış politika daha kayıp olmadan burada yakalanır.
	if r.MaxMemoryPolicy != "" && r.MaxMemoryPolicy != "noeviction" {
		lvl := lvWarn
		extra := "Şu an bellek sınırı tanımlı olmadığı için düşürme tetiklenmiyor, ancak sınır konulduğu anda kuyruk risk altına girer."
		if r.MaxMemoryBytes > 0 {
			lvl = lvCritical
			extra = "Bellek sınırı tanımlı olduğu için sınıra ulaşıldığında Redis kuyruk anahtarlarını silmeye başlayacak."
		}
		out = append(out, assessment{
			ID: "redis_policy", Level: lvl, Area: "redis",
			Title:   "Redis düşürme politikası kuyruk için uygun değil",
			Finding: fmt.Sprintf("maxmemory-policy = %q. Bu Redis olay kuyruğunu barındırıyor; noeviction dışındaki politikalar bellek dolduğunda İŞLENMEMİŞ OLAYLARI sessizce silebilir. %s", r.MaxMemoryPolicy, extra),
			Action:  "Redis yapılandırmasında `maxmemory-policy noeviction` ayarlayın. Böylece bellek dolduğunda kuyruk silinmek yerine yazma hatası döner ve olay ajanda yeniden denenir.",
			Metric:  fmt.Sprintf("politika=%s · kullanım %s / %s", r.MaxMemoryPolicy, fmtBytes(r.UsedMemoryBytes), fmtBytes(r.MaxMemoryBytes)),
		})
	}
	if r.MaxMemoryBytes > 0 && float64(r.UsedMemoryBytes)/float64(r.MaxMemoryBytes) > 0.8 {
		out = append(out, assessment{
			ID: "redis_mem", Level: lvWarn, Area: "redis",
			Title:   "Redis belleği doluyor",
			Finding: fmt.Sprintf("Bellek kullanımı %s / %s (%%%.0f). Kuyruk birikirse sınıra hızla ulaşılır.", fmtBytes(r.UsedMemoryBytes), fmtBytes(r.MaxMemoryBytes), float64(r.UsedMemoryBytes)/float64(r.MaxMemoryBytes)*100),
			Action:  "maxmemory sınırını yükseltin veya kuyruk birikmesinin nedenini giderin.",
			Metric:  fmt.Sprintf("%s istemci · %s ops/sn", fmtInt(r.ConnectedClient), fmtInt(r.OpsPerSec)),
		})
	}
	return out
}

// --- Biçimlendirme yardımcıları ---

func fmtInt(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	s := fmt.Sprintf("%d", v)
	var b []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			b = append(b, '.')
		}
		b = append(b, c)
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

func fmtBytes(v int64) string {
	if v <= 0 {
		return "0 B"
	}
	const unit = 1024
	if v < unit {
		return fmt.Sprintf("%d B", v)
	}
	div, exp := int64(unit), 0
	for n := v / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %s", float64(v)/float64(div), []string{"KB", "MB", "GB", "TB", "PB"}[exp])
}

func fmtDuration(sec float64) string {
	if sec <= 0 || math.IsInf(sec, 0) || math.IsNaN(sec) {
		return "-"
	}
	switch {
	case sec < 60:
		return fmt.Sprintf("%.0f sn", sec)
	case sec < 3600:
		return fmt.Sprintf("%.0f dk", sec/60)
	case sec < 86400:
		return fmt.Sprintf("%.1f saat", sec/3600)
	default:
		return fmt.Sprintf("%.1f gün", sec/86400)
	}
}

func joinTR(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		out := parts[0]
		for _, p := range parts[1:] {
			out += "; " + p
		}
		return out
	}
}

func capitalizeTR(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	switch r[0] {
	case 'i':
		r[0] = 'İ'
	case 'ı':
		r[0] = 'I'
	case 'ç':
		r[0] = 'Ç'
	case 'ö':
		r[0] = 'Ö'
	case 'ş':
		r[0] = 'Ş'
	case 'ü':
		r[0] = 'Ü'
	case 'ğ':
		r[0] = 'Ğ'
	default:
		if r[0] >= 'a' && r[0] <= 'z' {
			r[0] = r[0] - 'a' + 'A'
		}
	}
	return string(r)
}
