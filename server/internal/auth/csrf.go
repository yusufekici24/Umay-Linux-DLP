package auth

import (
	"net/http"
	"net/url"
)

// sameOriginOK çerezle kimlik doğrulanan uçlar için CSRF savunması (SameSite=Strict'e ek).
// Tarayıcı Sec-Fetch-Site gönderiyorsa yalnızca same-origin/none kabul edilir; yoksa
// Origin başlığı varsa host'u isteğin host'uyla eşleşmelidir. İkisi de yoksa (tarayıcı
// dışı istemci: CSRF için tarayıcı gerekir ve POST'ta Origin gönderir) izin verilir.
func sameOriginOK(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" {
		return sfs == "same-origin" || sfs == "none"
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Host == r.Host || u.Host == r.Header.Get("X-Forwarded-Host")
}

// RequireSameOrigin aynı köken değilse 403 döner.
func RequireSameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !sameOriginOK(r) {
			http.Error(w, `{"code":403,"message":"çapraz köken isteği reddedildi"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
