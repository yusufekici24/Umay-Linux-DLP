package secret

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "secret.key")
	if err := Init(keyFile); err != nil {
		t.Fatalf("Init: %v", err)
	}

	plain := "süper-gizli-SMTP-parolası-123!"
	enc := EncryptSecret(plain)
	if !strings.HasPrefix(enc, secretPrefix) {
		t.Fatalf("şifreli değer prefix taşımıyor: %q", enc)
	}
	if enc == plain {
		t.Fatal("değer şifrelenmemiş")
	}
	if got := DecryptSecret(enc); got != plain {
		t.Fatalf("round-trip başarısız: %q != %q", got, plain)
	}
}

func TestDecryptPassthroughPlaintext(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "secret.key")
	_ = Init(keyFile)
	// Legacy düz metin değer olduğu gibi dönmeli.
	if got := DecryptSecret("legacy-plain"); got != "legacy-plain" {
		t.Fatalf("düz metin değişmemeli: %q", got)
	}
}

func TestEncryptIdempotentAndEmpty(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "secret.key")
	_ = Init(keyFile)
	if EncryptSecret("") != "" {
		t.Fatal("boş değer şifrelenmemeli")
	}
	enc := EncryptSecret("x")
	if EncryptSecret(enc) != enc {
		t.Fatal("zaten şifreli değer tekrar şifrelenmemeli (idempotent)")
	}
}

func TestKeyPersistence(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "secret.key")
	_ = Init(keyFile)
	enc := EncryptSecret("kalıcı")
	// Aynı anahtar dosyasından yeniden başlat → çözebilmeli.
	if err := Init(keyFile); err != nil {
		t.Fatalf("ikinci Init: %v", err)
	}
	if got := DecryptSecret(enc); got != "kalıcı" {
		t.Fatalf("anahtar kalıcı değil: %q", got)
	}
}

func TestInitFailsWhenKeyNotPersistable(t *testing.T) {
	t.Setenv("DLP_SECRET_KEY", "")
	if err := Init("/nonexistent-dir-dlp/secret.key"); err == nil {
		t.Fatal("anahtar yazılamıyorsa Init hata vermeli (fail-closed)")
	}
}
