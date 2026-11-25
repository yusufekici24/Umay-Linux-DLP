package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTicketSingleUseAndExpiry(t *testing.T) {
	s := NewTicketStore()
	now := time.Now()
	s.now = func() time.Time { return now }
	tk := s.Issue("u1")
	if uid, ok := s.Redeem(tk); !ok || uid != "u1" {
		t.Fatal("ilk kullanım başarılı olmalı")
	}
	if _, ok := s.Redeem(tk); ok {
		t.Fatal("ikinci kullanım reddedilmeli")
	}
	tk = s.Issue("u1")
	now = now.Add(TicketTTL + time.Second)
	if _, ok := s.Redeem(tk); ok {
		t.Fatal("30 sn sonra geçersiz olmalı")
	}
	if _, ok := s.Redeem("uydurma"); ok {
		t.Fatal("bilinmeyen bilet reddedilmeli")
	}
}

func TestSameOrigin(t *testing.T) {
	cases := []struct {
		name        string
		sfs, origin string
		xfh         string
		want        bool
	}{
		{"başlıksız (cli)", "", "", "", true},
		{"same-origin", "same-origin", "", "", true},
		{"cross-site", "cross-site", "https://panel.test", "", false},
		{"same-site farklı alt alan", "same-site", "", "", false},
		{"origin eşleşir", "", "https://panel.test", "", true},
		{"origin yabancı", "", "https://evil.test", "", false},
		{"origin vekil host", "", "https://panel.public", "panel.public", true},
		{"origin bozuk", "", "null", "", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "http://panel.test/api/v1/auth/refresh", nil)
		if c.sfs != "" {
			r.Header.Set("Sec-Fetch-Site", c.sfs)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.xfh != "" {
			r.Header.Set("X-Forwarded-Host", c.xfh)
		}
		w := httptest.NewRecorder()
		RequireSameOrigin(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
		if got := w.Code == 200; got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
