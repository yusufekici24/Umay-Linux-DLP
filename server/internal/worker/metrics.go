package worker

import "sync/atomic"

// Metrics worker havuzunun çalışma sayaçları (Prometheus /metrics için).
// atomic ile eşzamanlı worker'lardan güvenli güncellenir.
type Metrics struct {
	Processed atomic.Int64 // başarıyla işlenen olay
	Failed    atomic.Int64 // işleme hatası (retry veya dead-letter)
	DeadLetter atomic.Int64 // dead-letter'a taşınan
	Retried   atomic.Int64 // yeniden kuyruğa alınan
}

// Metrics havuzun anlık sayaçlarına erişim verir.
func (p *Pool) Metrics() *Metrics {
	return p.metrics
}
