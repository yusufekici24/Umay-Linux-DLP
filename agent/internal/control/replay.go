package control

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/linuxdlp/agent/pkg/apitypes"
)

// replayGuard, sunucudan gelen agent komutlarını tekrar-gönderim (replay),
// süresi-dolmuş (stale) ve sel (flood) saldırılarına karşı korur.
//
// Üç katman:
//   - Tazelik: IssuedAt, [now-maxAge, now+maxSkew] penceresi dışındaysa reddet.
//     Yakalanan bir komut bir süre sonra tekrar oynatıldığında penceresi dolar.
//   - Dedup: aynı CommandID ikinci kez işlenmez (anlık tekrar oynatma).
//   - Hız sınırı: token-bucket; kısa sürede çok sayıda komut (restart loop vb.)
//     engellenir.
type replayGuard struct {
	mu sync.Mutex

	seen    map[string]time.Time // command_id -> ilk işlenme zamanı
	maxAge  time.Duration        // IssuedAt için geriye dönük kabul penceresi
	maxSkew time.Duration        // ileriye dönük saat kayması toleransı
	retain  time.Duration        // dedup kayıtları ne kadar tutulur

	tokens     float64
	maxTokens  float64
	refillRate float64 // saniyede eklenen token
	lastRefill time.Time
}

func newReplayGuard() *replayGuard {
	now := time.Now()
	return &replayGuard{
		seen:    make(map[string]time.Time),
		maxAge:  2 * time.Minute,
		maxSkew: 1 * time.Minute,
		retain:  15 * time.Minute,

		tokens:     5,
		maxTokens:  5,
		refillRate: 0.1, // ~10 saniyede 1 token (sürekli rejimde dakikada ~6)
		lastRefill: now,
	}
}

// admit komutu kabul edilebilirse nil, aksi halde reddetme nedenini döner.
// requireFresh true ise (yüksek etkili komutlar) IssuedAt ve CommandID zorunludur.
func (g *replayGuard) admit(cmd apitypes.AgentCommand, requireFresh bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := time.Now()

	// 1) Tazelik
	if !cmd.IssuedAt.IsZero() {
		age := now.Sub(cmd.IssuedAt)
		if age > g.maxAge {
			return fmt.Errorf("komut süresi dolmuş (%s önce üretildi)", age.Round(time.Second))
		}
		if age < -g.maxSkew {
			return fmt.Errorf("komut gelecekte üretilmiş (saat kayması %s)", (-age).Round(time.Second))
		}
	} else if requireFresh {
		return errors.New("issued_at eksik — yüksek etkili komut için zaman damgası zorunlu")
	}

	// 2) Dedup
	if cmd.CommandID == "" {
		if requireFresh {
			return errors.New("command_id eksik — yüksek etkili komut için zorunlu")
		}
		// command_id yoksa dedup yapılamaz; çağıran tarafça uyarı loglanır.
	} else {
		g.cleanup(now)
		if first, ok := g.seen[cmd.CommandID]; ok {
			return fmt.Errorf("komut zaten işlendi (replay): %s (%s önce)",
				cmd.CommandID, now.Sub(first).Round(time.Second))
		}
	}

	// 3) Hız sınırı (token-bucket)
	g.refill(now)
	if g.tokens < 1 {
		return errors.New("komut hız sınırı aşıldı (kısa sürede çok fazla komut)")
	}
	g.tokens--

	if cmd.CommandID != "" {
		g.seen[cmd.CommandID] = now
	}
	return nil
}

func (g *replayGuard) refill(now time.Time) {
	elapsed := now.Sub(g.lastRefill).Seconds()
	if elapsed <= 0 {
		return
	}
	g.tokens += elapsed * g.refillRate
	if g.tokens > g.maxTokens {
		g.tokens = g.maxTokens
	}
	g.lastRefill = now
}

// cleanup retain süresinden eski dedup kayıtlarını siler (sınırsız büyümeyi
// önler). Çağıran mu'yu tutuyor olmalıdır.
func (g *replayGuard) cleanup(now time.Time) {
	for id, ts := range g.seen {
		if now.Sub(ts) > g.retain {
			delete(g.seen, id)
		}
	}
}
