package api

import (
	"testing"

	"github.com/linuxdlp/server/internal/secret"
)

func TestMaskSetting(t *testing.T) {
	for _, c := range []struct {
		key, val string
		enc      bool
		want     string
	}{
		{"webhook_headers", "Authorization: Bearer x", false, "********"}, // eski satır, bayrak false
		{"smtp_password", "enc:v1:abc", true, "********"},
		{"webhook_headers", "", false, ""},
		{"smtp_host", "mail.local", false, "mail.local"},
	} {
		if got := maskSetting(c.key, c.val, c.enc); got != c.want {
			t.Errorf("%s: %q != %q", c.key, got, c.want)
		}
	}
}

func TestWebhookHeadersSecretKey(t *testing.T) {
	if !secret.IsSecretKey("webhook_headers") {
		t.Fatal("webhook_headers sır anahtarı olmalı")
	}
	// Eski düz metin okunabilir; çözme geçişi bozmaz.
	if got := secret.DecryptSecret("Authorization: Bearer x"); got != "Authorization: Bearer x" {
		t.Fatalf("düz metin değişti: %q", got)
	}
}
