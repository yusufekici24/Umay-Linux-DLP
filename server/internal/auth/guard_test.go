package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type failKV struct{}

func (failKV) Set(context.Context, string, any, time.Duration) error { return errors.New("redis yok") }
func (failKV) Exists(context.Context, string) (bool, error)          { return false, errors.New("redis yok") }

func newTestMgr(t *testing.T, users map[string]UserState, kvc kv) *JWTManager {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := NewJWTManager(key, &key.PublicKey)
	m.SetGuard(NewGuard(kvc, func(id string) (UserState, error) {
		st, ok := users[id]
		if !ok {
			return UserState{}, ErrUserNotFound
		}
		return st, nil
	}))
	return m
}

func call(t *testing.T, mw func(http.Handler) http.Handler, target, token string) int {
	t.Helper()
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if GetClaims(r.Context()).Role != "analyst" { // rol token'dan değil kayıttan
			t.Errorf("rol kayıttan gelmedi")
		}
		w.WriteHeader(200)
	}))
	req := httptest.NewRequest("GET", target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestAuthenticateFlows(t *testing.T) {
	users := map[string]UserState{"u1": {Role: "analyst", Active: true}}
	m := newTestMgr(t, users, failKV{}) // Redis hatası: bellek yedeği
	ctx := context.Background()
	access, _ := m.GenerateAccessToken("u1", "admin", "admin") // token rolü admin, kayıt analyst
	refresh, _ := m.GenerateRefreshToken("u1", "admin")
	mw := RequireJWT(m)

	if c := call(t, mw, "/x", access); c != 200 {
		t.Fatalf("access kabul edilmeli, %d", c)
	}
	if c := call(t, mw, "/x", refresh); c != 401 {
		t.Fatalf("refresh korumalı uçta 401 olmalı, %d", c)
	}
	// canlı akış ?access_token= yolu: refresh yine reddedilir
	q := RequireJWTQuery(m)
	if c := call(t, q, "/s?access_token="+refresh, ""); c != 401 {
		t.Fatalf("query yolunda refresh 401 olmalı, %d", c)
	}
	if c := call(t, q, "/s?access_token="+access, ""); c != 200 {
		t.Fatalf("query yolunda access 200 olmalı, %d", c)
	}

	// refresh rotasyonu: eski refresh ikinci kez kullanılamaz
	rc, err := m.VerifyRefresh(ctx, refresh)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Guard().Revoke(ctx, rc.ID, rc.ExpiresAt.Time) {
		t.Fatal("ilk iptal başarılı olmalı")
	}
	if _, err := m.VerifyRefresh(ctx, refresh); err == nil {
		t.Fatal("kullanılmış refresh reddedilmeli")
	}
	if m.Guard().Revoke(ctx, rc.ID, rc.ExpiresAt.Time) {
		t.Fatal("ikinci iptal/kullanım false dönmeli")
	}
	if _, err := m.VerifyRefresh(ctx, access); err == nil {
		t.Fatal("access refresh olarak kabul edilmemeli")
	}

	// logout: access jti iptal -> 401
	ac, _ := m.Verify(access)
	m.Guard().Revoke(ctx, ac.ID, ac.ExpiresAt.Time)
	if c := call(t, mw, "/x", access); c != 401 {
		t.Fatalf("logout sonrası access 401 olmalı, %d", c)
	}
}

func TestInactiveOrDeletedUser(t *testing.T) {
	users := map[string]UserState{"u1": {Role: "analyst", Active: true}}
	m := newTestMgr(t, users, nil)
	access, _ := m.GenerateAccessToken("u1", "admin", "analyst")
	mw := RequireJWT(m)
	if c := call(t, mw, "/x", access); c != 200 {
		t.Fatalf("200 beklenir, %d", c)
	}
	users["u1"] = UserState{Role: "analyst", Active: false}
	if c := call(t, mw, "/x", access); c != 200 {
		t.Fatalf("önbellek içinde hâlâ 200 (≤30sn) beklenir, %d", c)
	}
	m.Guard().Invalidate("u1")
	if c := call(t, mw, "/x", access); c != 401 {
		t.Fatalf("pasifleştirme sonrası 401 beklenir, %d", c)
	}
	delete(users, "u1")
	m.Guard().Invalidate("u1")
	if c := call(t, mw, "/x", access); c != 401 {
		t.Fatalf("silinmiş kullanıcı 401 beklenir, %d", c)
	}
}
