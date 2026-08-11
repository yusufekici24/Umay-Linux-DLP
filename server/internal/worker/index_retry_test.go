package worker

import (
	"testing"
	"time"
)

func TestIndexRetryDelay_UstelArtar(t *testing.T) {
	cases := []struct {
		attempts int64
		want     time.Duration
	}{
		{1, 30 * time.Second},
		{2, 1 * time.Minute},
		{3, 2 * time.Minute},
		{4, 4 * time.Minute},
		{5, 8 * time.Minute},
		{6, 16 * time.Minute},
	}
	for _, c := range cases {
		if got := indexRetryDelay(c.attempts); got != c.want {
			t.Errorf("%d. denemede %v bekleniyordu, %v geldi", c.attempts, c.want, got)
		}
	}
}

// Geri çekilme üst sınırı aşılmamalı — OpenSearch uzun süre kapalıysa
// yeniden denemeler saatlerce ertelenmemeli.
func TestIndexRetryDelay_UstSinirdaDurur(t *testing.T) {
	for _, attempts := range []int64{7, 10, 50, 1000} {
		if got := indexRetryDelay(attempts); got != indexRetryMaxWait {
			t.Errorf("%d. denemede üst sınır (%v) bekleniyordu, %v geldi", attempts, indexRetryMaxWait, got)
		}
	}
}

// Sıfır/negatif deneme sayısı (bozuk Redis değeri) taban gecikmeye düşmeli,
// asla sıfır veya negatif olmamalı — aksi hâlde sıcak döngü oluşur.
func TestIndexRetryDelay_GecersizGirdiTabanaDuser(t *testing.T) {
	for _, attempts := range []int64{0, -1, -100} {
		if got := indexRetryDelay(attempts); got != indexRetryBaseWait {
			t.Errorf("geçersiz deneme sayısı %d için taban (%v) bekleniyordu, %v geldi", attempts, indexRetryBaseWait, got)
		}
	}
}

// maxIndexRetries ile gecikme dizisi tutarlı olmalı: son denemeden sonra
// toplam bekleme makul bir aralıkta kalsın (yaklaşık yarım saat).
func TestIndexRetry_ToplamPencereMakul(t *testing.T) {
	var total time.Duration
	for i := int64(1); i < maxIndexRetries; i++ {
		total += indexRetryDelay(i)
	}
	if total < 15*time.Minute || total > 2*time.Hour {
		t.Errorf("toplam yeniden deneme penceresi makul aralıkta değil: %v", total)
	}
}
