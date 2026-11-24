package auth

import (
	"context"
	"errors"
	"sync"
	"time"
)

// kv Redis istemcisinin kullanılan alt kümesi (cache.Client uyar).
type kv interface {
	Set(ctx context.Context, key string, value any, ttl time.Duration) error
	Exists(ctx context.Context, key string) (bool, error)
}

// UserState kimliği doğrulanan yöneticinin güncel (DB) durumu.
type UserState struct {
	Role   string
	Active bool
	// TokensValidAfter: bundan önce üretilmiş token'lar reddedilir (parola/MFA sıfırlama, pasifleştirme).
	TokensValidAfter time.Time
}

// ErrUserNotFound lookup'ın "kullanıcı yok" sonucu.
var ErrUserNotFound = errors.New("kullanıcı yok")

const userCacheTTL = 30 * time.Second

type userEntry struct {
	st  UserState
	exp time.Time
}

// Guard token iptal listesi (Redis + bellek yedeği) ve kullanıcı durumu
// önbelleğini tutar. Bellek tarafı tek sunucu süreci için kesindir; Redis
// yeniden başlatma/çok örnek için kalıcılık sağlar.
type Guard struct {
	redis  kv
	lookup func(id string) (UserState, error)

	mu      sync.Mutex
	revoked map[string]time.Time
	users   map[string]userEntry
}

// NewGuard redis ve lookup nil olabilir (yalnızca bellek / kullanıcı kontrolsüz).
func NewGuard(r kv, lookup func(id string) (UserState, error)) *Guard {
	return &Guard{redis: r, lookup: lookup, revoked: map[string]time.Time{}, users: map[string]userEntry{}}
}

func revKey(jti string) string { return "jwt:revoked:" + jti }

// IsRevoked jti iptal edilmişse true. Redis hatasında bellek listesine güvenilir.
func (g *Guard) IsRevoked(ctx context.Context, jti string) bool {
	g.mu.Lock()
	exp, ok := g.revoked[jti]
	g.mu.Unlock()
	if ok && time.Now().Before(exp) {
		return true
	}
	if g.redis != nil {
		if ex, err := g.redis.Exists(ctx, revKey(jti)); err == nil && ex {
			return true
		}
	}
	return false
}

// Revoke jti'yi süre sonuna kadar iptal eder. Zaten iptal edilmişse false döner
// (refresh rotasyonunda çifte kullanımı yakalamak için).
func (g *Guard) Revoke(ctx context.Context, jti string, until time.Time) bool {
	if jti == "" || !until.After(time.Now()) {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for k, e := range g.revoked {
		if now.After(e) {
			delete(g.revoked, k)
		}
	}
	if e, ok := g.revoked[jti]; ok && now.Before(e) {
		return false
	}
	if g.redis != nil {
		if ex, err := g.redis.Exists(ctx, revKey(jti)); err == nil && ex {
			g.revoked[jti] = until
			return false
		}
	}
	g.revoked[jti] = until
	if g.redis != nil {
		_ = g.redis.Set(ctx, revKey(jti), "1", time.Until(until)) // hata: bellek yedeği geçerli
	}
	return true
}

// User kullanıcı durumunu önbellekten (≤30 sn) ya da lookup'tan verir.
func (g *Guard) User(id string) (UserState, error) {
	if g.lookup == nil {
		return UserState{Role: "", Active: true}, nil
	}
	g.mu.Lock()
	e, ok := g.users[id]
	g.mu.Unlock()
	if ok && time.Now().Before(e.exp) {
		return e.st, nil
	}
	st, err := g.lookup(id)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return UserState{}, ErrUnauthorized
		}
		return UserState{}, err
	}
	g.mu.Lock()
	g.users[id] = userEntry{st, time.Now().Add(userCacheTTL)}
	g.mu.Unlock()
	return st, nil
}

// Invalidate kullanıcı pasifleştirme/silme/rol/tokens_valid_after değişikliğinde önbelleği temizler (nil-güvenli).
func (g *Guard) Invalidate(id string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	delete(g.users, id)
	g.mu.Unlock()
}
