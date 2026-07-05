package auth

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/cache"
	"github.com/rs/zerolog/log"
)

// RequireStaticToken sabit bir bearer token ile korunan uçlar için middleware
// (örn. Prometheus /metrics scrape). Karşılaştırma sabit-zamanlıdır.
func RequireStaticToken(token string) func(http.Handler) http.Handler {
	want := []byte("Bearer " + token)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := []byte(r.Header.Get("Authorization"))
			if len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1 {
				http.Error(w, "yetkisiz", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func SecurityHeaders(isAgentAPI bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()

			h.Set("Server", "-")
			h.Set("X-Powered-By", "")

			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("X-XSS-Protection", "0")
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Permissions-Policy",
				"accelerometer=(), autoplay=(), camera=(), display-capture=(), "+
					"encrypted-media=(), fullscreen=(self), geolocation=(), gyroscope=(), "+
					"magnetometer=(), microphone=(), midi=(), payment=(), usb=(), "+
					"interest-cohort=()")

			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			h.Set("X-Permitted-Cross-Domain-Policies", "none")
			h.Set("X-DNS-Prefetch-Control", "off")

			if isAgentAPI || strings.HasPrefix(r.URL.Path, "/api/") {

				h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
				h.Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
				h.Set("Pragma", "no-cache")
			} else {

				h.Set("Content-Security-Policy",
					"default-src 'self'; "+
						"script-src 'self'; "+
						"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "+
						"img-src 'self' data: blob:; "+
						"font-src 'self' https://fonts.gstatic.com; "+
						"connect-src 'self'; "+
						"object-src 'none'; "+
						"frame-ancestors 'none'; "+
						"base-uri 'self'; "+
						"form-action 'self'; "+
						"manifest-src 'self'")
				h.Set("Cache-Control", "no-store")
			}

			next.ServeHTTP(w, r)
		})
	}
}

func MaxBodySize(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

func LoginRateLimiter(redisClient *cache.Client, trustedProxies []string) func(http.Handler) http.Handler {
	proxies := make(map[string]bool, len(trustedProxies))
	for _, p := range trustedProxies {
		proxies[p] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := RealIP(r, proxies)
			key := "login_rate:" + ip

			count, err := redisClient.Incr(r.Context(), key)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			if count == 1 {
				_ = redisClient.Expire(r.Context(), key, 60*time.Second)
			}

			if count > 5 {
				log.Warn().Str("ip", ip).Int64("attempts", count).Msg("login rate limit aşıldı")
				w.Header().Set("Retry-After", "60")
				http.Error(w, `{"code":429,"message":"çok fazla giriş denemesi, 60 saniye bekleyin"}`,
					http.StatusTooManyRequests)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func RecordLoginFailure(ctx context.Context, redisClient *cache.Client, ip string) {
	key := "brute:" + ip
	count, err := redisClient.Incr(ctx, key)
	if err != nil {
		return
	}
	if count == 1 {
		_ = redisClient.Expire(ctx, key, 15*time.Minute)
	}
	if count >= 10 {
		log.Warn().Str("ip", ip).Msg("IP brute-force koruması: 15 dakika kilitlendi")
	}
}

func ClearLoginFailures(ctx context.Context, redisClient *cache.Client, ip string) {
	_ = redisClient.Del(ctx, "brute:"+ip, "login_rate:"+ip)
}

func IsLockedOut(ctx context.Context, redisClient *cache.Client, ip string) bool {
	val, err := redisClient.Get(ctx, "brute:"+ip)
	if err != nil {
		return false
	}
	count, err := strconv.Atoi(val)
	if err != nil {
		return false
	}
	return count >= 10
}

func RealIP(r *http.Request, trustedProxies map[string]bool) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}

	if trustedProxies[remoteHost] {
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			ip := strings.TrimSpace(strings.Split(forwarded, ",")[0])
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
		if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
			if net.ParseIP(realIP) != nil {
				return realIP
			}
		}
	}

	return remoteHost
}
