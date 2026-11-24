package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	path    string               // doluysa seen diske kalıcıdır (yeniden başlatmada sıfırlanmaz)
	maxAge  time.Duration        // IssuedAt için geriye dönük kabul penceresi
	maxSkew time.Duration        // ileriye dönük saat kayması toleransı
	retain  time.Duration        // dedup kayıtları ne kadar tutulur

	tokens     float64
	maxTokens  float64
	refillRate float64 // saniyede eklenen token
	lastRefill time.Time
}

// maxSeenEntries kalıcı dedup listesinin üst sınırı (en eskiler atılır).
const maxSeenEntries = 1024

// newReplayGuard path boş değilse görülen command_id listesini oradan yükler ve
// her kabulde yazar. Kayıtlar retain süresi (TTL) dolunca atılır.
func newReplayGuard(path string) *replayGuard {
	now := time.Now()
	g := &replayGuard{
		path:    path,
		seen:    make(map[string]time.Time),
		maxAge:  2 * time.Minute,
		maxSkew: 1 * time.Minute,
		retain:  15 * time.Minute,

		tokens:     5,
		maxTokens:  5,
		refillRate: 0.1, // ~10 saniyede 1 token (sürekli rejimde dakikada ~6)
		lastRefill: now,
	}
	g.load(now)
	return g
}

func (g *replayGuard) load(now time.Time) {
	if g.path == "" {
		return
	}
	raw, err := os.ReadFile(g.path)
	if err != nil {
		return
	}
	var m map[string]time.Time
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	for id, ts := range m {
		if now.Sub(ts) <= g.retain {
			g.seen[id] = ts
		}
	}
}

// persist çağıran mu'yu tutar. Yazma hatası dedup'ı bellekte sürdürür.
func (g *replayGuard) persist() {
	if g.path == "" {
		return
	}
	for len(g.seen) > maxSeenEntries {
		oldestID, oldest := "", time.Time{}
		for id, ts := range g.seen {
			if oldestID == "" || ts.Before(oldest) {
				oldestID, oldest = id, ts
			}
		}
		delete(g.seen, oldestID)
	}
	b, _ := json.Marshal(g.seen)
	tmp := g.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, g.path)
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
		g.persist()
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
