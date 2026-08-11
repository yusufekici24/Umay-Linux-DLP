package telemetry

import (
	"testing"
	"time"

	"github.com/linuxdlp/server/internal/search"
)

func TestRate_SayacGerilediginde0Doner(t *testing.T) {
	// OpenSearch veya sunucu yeniden başladığında kümülatif sayaç sıfırlanır;
	// bu durumda hız negatif çıkmamalı, grafikte sıçrama olmamalı.
	if got := rate(10, 1000, 15); got != 0 {
		t.Errorf("gerileyen sayaçta 0 bekleniyordu, %v geldi", got)
	}
	if got := rate(1150, 1000, 15); got != 10 {
		t.Errorf("150/15sn = 10 bekleniyordu, %v geldi", got)
	}
	if got := rate(1000, 1000, 0); got != 0 {
		t.Errorf("sıfır süre için 0 bekleniyordu, %v geldi", got)
	}
}

func TestAvgLatency(t *testing.T) {
	if got := avgLatency(500, 100); got != 5 {
		t.Errorf("500ms/100 işlem = 5ms bekleniyordu, %v geldi", got)
	}
	if got := avgLatency(500, 0); got != 0 {
		t.Errorf("işlem yokken 0 bekleniyordu, %v geldi", got)
	}
	if got := avgLatency(-10, 5); got != 0 {
		t.Errorf("negatif süre farkında 0 bekleniyordu, %v geldi", got)
	}
}

// Halka tampon kapasiteyi aşınca en eskiyi düşürüp sırayı korumalı.
func TestSamplerRing_SiraVeTasma(t *testing.T) {
	s := New(nil, nil, time.Second, 3)
	base := time.Now().UTC()
	for i := 0; i < 5; i++ {
		s.ring[s.next] = Sample{T: base.Add(time.Duration(i) * time.Second), QueueDepth: int64(i)}
		s.next = (s.next + 1) % len(s.ring)
		if s.next == 0 {
			s.filled = true
		}
	}
	got := s.Samples()
	if len(got) != 3 {
		t.Fatalf("kapasite 3 iken %d örnek döndü", len(got))
	}
	for i, want := range []int64{2, 3, 4} {
		if got[i].QueueDepth != want {
			t.Errorf("%d. örnek %d bekleniyordu, %d geldi", i, want, got[i].QueueDepth)
		}
	}
}

func TestSamplerRing_DolmadanOnce(t *testing.T) {
	s := New(nil, nil, time.Second, 5)
	if len(s.Samples()) != 0 {
		t.Fatal("yeni örnekleyici boş olmalı")
	}
	if _, ok := s.Latest(); ok {
		t.Fatal("örnek yokken Latest false dönmeli")
	}

	s.ring[0] = Sample{QueueDepth: 7}
	s.next = 1
	got := s.Samples()
	if len(got) != 1 || got[0].QueueDepth != 7 {
		t.Fatalf("tek örnek bekleniyordu: %+v", got)
	}
	last, ok := s.Latest()
	if !ok || last.QueueDepth != 7 {
		t.Fatalf("Latest son örneği vermeliydi: %+v ok=%v", last, ok)
	}
}

func TestWindow_SureyeGoreFiltreler(t *testing.T) {
	s := New(nil, nil, time.Second, 10)
	now := time.Now().UTC()
	// 0, 10, 20, 30 dakika önce alınmış dört örnek.
	for i, dk := range []int{30, 20, 10, 0} {
		s.ring[i] = Sample{T: now.Add(-time.Duration(dk) * time.Minute), QueueDepth: int64(i)}
		s.next = i + 1
	}
	got := s.Window(15 * time.Minute)
	if len(got) != 2 {
		t.Fatalf("son 15 dakikada 2 örnek bekleniyordu, %d geldi", len(got))
	}
	if got[0].QueueDepth != 2 {
		t.Errorf("pencere 10 dakikalık örnekten başlamalıydı, %d geldi", got[0].QueueDepth)
	}
	if len(s.Window(0)) != 4 {
		t.Error("sıfır süre tüm örnekleri vermeli")
	}
	if got := s.Window(time.Minute); len(got) != 1 {
		t.Errorf("son 1 dakikada 1 örnek bekleniyordu, %d geldi", len(got))
	}
}

func TestQueueTrend(t *testing.T) {
	now := time.Now().UTC()
	samples := []Sample{
		{T: now.Add(-100 * time.Second), QueueDepth: 100},
		{T: now, QueueDepth: 300},
	}
	first, last, slope := QueueTrend(samples)
	if first != 100 || last != 300 {
		t.Errorf("uç değerler 100/300 bekleniyordu: %d/%d", first, last)
	}
	if slope < 1.99 || slope > 2.01 {
		t.Errorf("eğim 2 olay/sn bekleniyordu, %v geldi", slope)
	}

	// Tek örnek veya boş girdide bölme hatası olmamalı.
	if _, _, s := QueueTrend(samples[:1]); s != 0 {
		t.Errorf("tek örnekte eğim 0 olmalı, %v geldi", s)
	}
	if _, _, s := QueueTrend(nil); s != 0 {
		t.Errorf("boş girdide eğim 0 olmalı, %v geldi", s)
	}
}

func TestPeakVeAvgProcessed(t *testing.T) {
	samples := []Sample{
		{ProcessedPerS: 1}, {ProcessedPerS: 9}, {ProcessedPerS: 5},
	}
	if got := PeakProcessed(samples); got != 9 {
		t.Errorf("tepe 9 bekleniyordu, %v geldi", got)
	}
	if got := AvgProcessed(samples); got != 5 {
		t.Errorf("ortalama 5 bekleniyordu, %v geldi", got)
	}
	if got := AvgProcessed(nil); got != 0 {
		t.Errorf("boş girdide 0 bekleniyordu, %v geldi", got)
	}
}

func TestDugumToplayicilari(t *testing.T) {
	nodes := []search.NodeStat{
		{IndexTotal: 100, IndexTimeMs: 500, QueryTotal: 10, QueryTimeMs: 50, WriteQueue: 3, WriteRejected: 1, HeapUsedPercent: 40, CPUPercent: 10},
		{IndexTotal: 200, IndexTimeMs: 700, QueryTotal: 20, QueryTimeMs: 30, WriteQueue: 2, WriteRejected: 0, HeapUsedPercent: 75, CPUPercent: 55},
	}
	if total, ms := sumIndexing(nodes); total != 300 || ms != 1200 {
		t.Errorf("indeksleme toplamı 300/1200 bekleniyordu: %d/%d", total, ms)
	}
	if total, ms := sumSearching(nodes); total != 30 || ms != 80 {
		t.Errorf("arama toplamı 30/80 bekleniyordu: %d/%d", total, ms)
	}
	if got := sumWriteQueue(nodes); got != 5 {
		t.Errorf("yazma kuyruğu 5 bekleniyordu, %d geldi", got)
	}
	if got := sumWriteRejected(nodes); got != 1 {
		t.Errorf("yazma reddi 1 bekleniyordu, %d geldi", got)
	}
	// Heap ve CPU'da toplam değil EN KÖTÜ düğüm anlamlıdır.
	if got := maxHeapPct(nodes); got != 75 {
		t.Errorf("en yüksek heap 75 bekleniyordu, %d geldi", got)
	}
	if got := maxCPUPct(nodes); got != 55 {
		t.Errorf("en yüksek CPU 55 bekleniyordu, %d geldi", got)
	}
}

func TestNew_VarsayilanlariUygular(t *testing.T) {
	s := New(nil, nil, 0, 0)
	if s.Interval() != DefaultInterval {
		t.Errorf("varsayılan aralık uygulanmadı: %v", s.Interval())
	}
	if len(s.ring) != DefaultCapacity {
		t.Errorf("varsayılan kapasite uygulanmadı: %d", len(s.ring))
	}
}

// Bağımlılıklar nil iken (OpenSearch kapalı, havuz yok) örnekleme çökmemeli.
func TestCollect_NilBagimliliklarlaCalisir(t *testing.T) {
	s := New(nil, nil, time.Second, 4)
	s.collect(t.Context())
	if _, ok := s.Latest(); !ok {
		t.Fatal("nil bağımlılıklarla da bir örnek yazılmalıydı")
	}
}

func TestStop_IkiKezCagrilabilir(t *testing.T) {
	s := New(nil, nil, time.Second, 4)
	s.Stop()
	s.Stop() // kapalı kanalı ikinci kez kapatmamalı
}
