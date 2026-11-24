package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/linuxdlp/server/internal/auth"
)

func TestRefreshCookieAttributes(t *testing.T) {
	c := refreshCookie("tok", 30*time.Minute)
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/api/v1/auth" || c.MaxAge != 1800 {
		t.Fatalf("çerez öznitelikleri hatalı: %+v", c)
	}
	h := c.String()
	for _, want := range []string{"HttpOnly", "Secure", "SameSite=Strict", "Path=/api/v1/auth"} {
		if !strings.Contains(h, want) {
			t.Errorf("%s eksik: %s", want, h)
		}
	}
	if d := refreshCookie("tok", 0); d.MaxAge != -1 || d.Value != "" {
		t.Fatalf("silme çerezi hatalı: %+v", d)
	}
}

func TestLoginResponseHasNoRefreshToken(t *testing.T) {
	b, _ := json.Marshal(loginResponse{AccessToken: "a", Role: "admin"})
	if strings.Contains(string(b), "refresh") {
		t.Fatalf("JSON yanıtta refresh token olmamalı: %s", b)
	}
}

func TestRefreshTokenFromCookieThenBody(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/v1/auth/refresh", strings.NewReader(`{"refresh_token":"govde"}`))
	if got := refreshTokenFrom(httptest.NewRecorder(), r); got != "govde" {
		t.Fatalf("geçiş: gövde kabul edilmeli, %q", got)
	}
	r = httptest.NewRequest("POST", "/api/v1/auth/refresh", strings.NewReader(`{"refresh_token":"govde"}`))
	r.AddCookie(&http.Cookie{Name: refreshCookieName, Value: "cerez"})
	if got := refreshTokenFrom(httptest.NewRecorder(), r); got != "cerez" {
		t.Fatalf("çerez öncelikli olmalı, %q", got)
	}
}

func TestRefreshForeignOriginForbidden(t *testing.T) {
	called := false
	h := auth.RequireSameOrigin(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	r := httptest.NewRequest("POST", "http://panel.test/api/v1/auth/refresh", nil)
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 || called {
		t.Fatalf("yabancı Origin 403 olmalı: %d", w.Code)
	}
}

func TestStreamTicketFlow(t *testing.T) {
	b := NewEventBroker()
	stream := func(url string) int {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // geçerli bilette akış hemen biter
		w := httptest.NewRecorder()
		b.Stream(w, httptest.NewRequest("GET", url, nil).WithContext(ctx))
		return w.Code
	}
	if c := stream("/api/v1/events/stream?access_token=herhangi"); c != 401 {
		t.Fatalf("access_token query reddedilmeli, %d", c)
	}
	tk := b.tickets.Issue("u1")
	if c := stream("/api/v1/events/stream?ticket=" + tk); c != 200 {
		t.Fatalf("geçerli bilet 200 olmalı, %d", c)
	}
	if c := stream("/api/v1/events/stream?ticket=" + tk); c != 401 {
		t.Fatalf("bilet tek kullanımlık olmalı, %d", c)
	}
}

func TestStreamAliveAndCloseUser(t *testing.T) {
	start := time.Now().UTC()
	if streamAlive(auth.UserState{Active: false}, start) {
		t.Fatal("pasif kullanıcının akışı kapanmalı")
	}
	if streamAlive(auth.UserState{Active: true, TokensValidAfter: start.Add(5 * time.Second)}, start) {
		t.Fatal("tokens_valid_after sonrası akış kapanmalı")
	}
	if !streamAlive(auth.UserState{Active: true, TokensValidAfter: start.Add(-time.Hour)}, start) {
		t.Fatal("sağlıklı akış açık kalmalı")
	}
	b := NewEventBroker()
	ctx, cancel := context.WithCancel(context.Background())
	b.subscribe("u1", cancel)
	b.CloseUser("u1")
	if ctx.Err() == nil {
		t.Fatal("CloseUser akışı kesmeli")
	}
}
