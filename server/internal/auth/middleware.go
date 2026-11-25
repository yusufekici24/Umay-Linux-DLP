package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/cache"
	"github.com/rs/zerolog/log"
)

type contextKey string

const ClaimsKey contextKey = "claims"

func RequireJWT(jwtMgr *JWTManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
				http.Error(w, `{"code":401,"message":"token gerekli"}`, http.StatusUnauthorized)
				return
			}

			tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
			claims, err := jwtMgr.Authenticate(r.Context(), tokenStr)
			if err != nil {
				log.Warn().Err(err).Str("remote", r.RemoteAddr).Msg("geçersiz JWT")
				http.Error(w, `{"code":401,"message":"geçersiz token"}`, http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireJWTQuery SSE/EventSource uçları için: EventSource özel header
// gönderemediğinden token'ı ?access_token= query parametresinden de kabul eder.
// Authorization header'ı öncelikli; yoksa query'ye düşer.
func RequireJWTQuery(jwtMgr *JWTManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenStr := ""
			if ah := r.Header.Get("Authorization"); strings.HasPrefix(ah, "Bearer ") {
				tokenStr = strings.TrimPrefix(ah, "Bearer ")
			} else {
				tokenStr = r.URL.Query().Get("access_token")
			}
			if tokenStr == "" {
				http.Error(w, `{"code":401,"message":"token gerekli"}`, http.StatusUnauthorized)
				return
			}
			claims, err := jwtMgr.Authenticate(r.Context(), tokenStr)
			if err != nil {
				http.Error(w, `{"code":401,"message":"geçersiz token"}`, http.StatusUnauthorized)
				return
			}
			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func RequireRole(roles ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]bool, len(roles))
	for _, r := range roles {
		allowed[r] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := r.Context().Value(ClaimsKey).(*Claims)
			if !ok || !allowed[claims.Role] {
				http.Error(w, `{"code":403,"message":"yetersiz yetki"}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func RateLimiter(redisClient *cache.Client, limit int, window time.Duration, trustedProxies []string) func(http.Handler) http.Handler {
	proxies := make(map[string]bool, len(trustedProxies))
	for _, p := range trustedProxies {
		proxies[p] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// İstemci IP'si yalnızca güvenilen proxy'lerden gelen X-Forwarded-For
			// başlığıyla belirlenir; aksi halde saldırgan başlığı taklit ederek
			// her istekte taze bir kova (bucket) alıp limiti aşabilirdi.
			ip := RealIP(r, proxies)
			key := "rate:" + r.URL.Path + ":" + ip

			count, err := redisClient.Incr(r.Context(), key)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}

			if count == 1 {
				_ = redisClient.Expire(r.Context(), key, window)
			}

			if count > int64(limit) {
				w.Header().Set("Retry-After", window.String())
				http.Error(w, `{"code":429,"message":"çok fazla istek"}`, http.StatusTooManyRequests)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// APIRateLimiter tüm /api/ isteklerine istemci IP'si başına global bir üst
// sınır uygular (yol fark etmeksizin tek kova). Path-bazlı RateLimiter tek bir
// ucu korurken bu, kimlik doğrulamadan önce toplam istek hacmini sınırlayarak
// dağıtık kötüye kullanımı (birçok farklı ucu hızla dövme) frenler. Statik
// varlıklar (SPA, JS/CSS) sayılmaz — Redis yükü yalnızca API'ye biner.
func APIRateLimiter(redisClient *cache.Client, limit int, window time.Duration, trustedProxies []string) func(http.Handler) http.Handler {
	proxies := make(map[string]bool, len(trustedProxies))
	for _, p := range trustedProxies {
		proxies[p] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				next.ServeHTTP(w, r)
				return
			}
			ip := RealIP(r, proxies)
			key := "apirate:" + ip

			count, err := redisClient.Incr(r.Context(), key)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			if count == 1 {
				_ = redisClient.Expire(r.Context(), key, window)
			}
			if count > int64(limit) {
				w.Header().Set("Retry-After", window.String())
				http.Error(w, `{"code":429,"message":"çok fazla istek"}`, http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func GetClaims(ctx context.Context) *Claims {
	claims, _ := ctx.Value(ClaimsKey).(*Claims)
	return claims
}

func AgentAuth(lookupAgent func(certSerial string) (agentID string, err error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				http.Error(w, `{"code":401,"message":"istemci sertifikası gerekli"}`, http.StatusUnauthorized)
				return
			}
			serial := r.TLS.PeerCertificates[0].SerialNumber.String()
			agentID, err := lookupAgent(serial)
			if err != nil {
				http.Error(w, `{"code":401,"message":"bilinmeyen ajan, önce kayıt gerekli"}`, http.StatusUnauthorized)
				return
			}
			claims := &Claims{ActorID: agentID, ActorType: "agent"}
			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
