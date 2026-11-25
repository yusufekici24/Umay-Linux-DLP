package worker

import "sync/atomic"

// Metrics worker havuzunun çalışma sayaçları (Prometheus /metrics için).
// atomic ile eşzamanlı worker'lardan güvenli güncellenir.
type Metrics struct {
	Processed  atomic.Int64 // başarıyla işlenen olay
	Failed     atomic.Int64 // işleme hatası (retry veya dead-letter)
	DeadLetter atomic.Int64 // dead-letter'a taşınan
	Retried    atomic.Int64 // yeniden kuyruğa alınan

	RequeueFailed   atomic.Int64 // retry/dead-letter yazımı başarısız (iş processing'de kaldı)
	AlertRetried    atomic.Int64 // bildirimi başarısız, yeniden deneme takvimine alınan alarm
	AlertDeadLetter atomic.Int64 // bildirim denemeleri tükenen alarm

	// OpenSearch indeksleme sonucu. Olay PostgreSQL'e yazıldıktan sonra
	// indekslenir; hata olayı düşürmez ama arama kopyasını eksik bırakır.
	// Bu sayaçlar performans ekranındaki "arama kopyası tutarlılığı"
	// değerlendirmesini besler.
	Indexed         atomic.Int64 // başarıyla indekslenen (ilk deneme + kurtarılan)
	IndexFailed     atomic.Int64 // ilk denemede indekslenemeyen
	IndexRetried    atomic.Int64 // yeniden deneme takvimine alınan
	IndexRecovered  atomic.Int64 // yeniden denemede başarıyla indekslenen
	IndexDeadLetter atomic.Int64 // tüm denemeler tükendiği hâlde indekslenemeyen
	IndexDropped    atomic.Int64 // yeniden denemeden önce olayı silinmiş (saklama)
}

// Metrics havuzun anlık sayaçlarına erişim verir.
func (p *Pool) Metrics() *Metrics {
	return p.metrics
}
