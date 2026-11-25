package auth

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	UserLockThreshold = 10
	UserLockWindow    = 15 * time.Minute
)

// counter Redis alt kümesi (cache.Client uyar).
type counter interface {
	Incr(ctx context.Context, key string) (int64, error)
	Expire(ctx context.Context, key string, ttl time.Duration) error
	Get(ctx context.Context, key string) (string, error)
	Del(ctx context.Context, keys ...string) error
}

// UserLimiter kullanıcı adı başına başarısız deneme sayacı (IP kilidine ek).
// Redis yoksa/hata verirse bellekteki sayaç kullanılır. Var olmayan kullanıcı adları
// da aynı şekilde sayılır (kullanıcı adı numaralandırması olmasın).
type UserLimiter struct {
	redis counter // nil olabilir

	mu  sync.Mutex
	mem map[string]memCount
}

type memCount struct {
	n   int
	exp time.Time
}

func NewUserLimiter(r counter) *UserLimiter {
	return &UserLimiter{redis: r, mem: map[string]memCount{}}
}

func userKey(u string) string { return "brute_user:" + strings.ToLower(u) }

// Locked kullanıcı adı kilitliyse true (doğru parola da reddedilmeli).
func (l *UserLimiter) Locked(ctx context.Context, user string) bool {
	k := userKey(user)
	if l.redis != nil {
		if v, err := l.redis.Get(ctx, k); err == nil {
			if n, _ := strconv.Atoi(v); n >= UserLockThreshold {
				return true
			}
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.mem[k]
	return ok && time.Now().Before(c.exp) && c.n >= UserLockThreshold
}

// Fail bir başarısız denemeyi sayar (parola ya da MFA kodu hatası).
func (l *UserLimiter) Fail(ctx context.Context, user string) {
	k := userKey(user)
	if l.redis != nil {
		if n, err := l.redis.Incr(ctx, k); err == nil {
			if n == 1 {
				_ = l.redis.Expire(ctx, k, UserLockWindow)
			}
		}
	}
	// Bellek her zaman da sayılır: Redis geçici düşerse kilit kaçmaz.
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for kk, c := range l.mem {
		if now.After(c.exp) {
			delete(l.mem, kk)
		}
	}
	c := l.mem[k]
	if c.exp.IsZero() {
		c.exp = now.Add(UserLockWindow)
	}
	c.n++
	l.mem[k] = c
}

// Clear başarılı (tam) girişte sayacı sıfırlar.
func (l *UserLimiter) Clear(ctx context.Context, user string) {
	k := userKey(user)
	if l.redis != nil {
		_ = l.redis.Del(ctx, k)
	}
	l.mu.Lock()
	delete(l.mem, k)
	l.mu.Unlock()
}
