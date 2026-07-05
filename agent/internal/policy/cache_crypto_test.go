package policy

import (
	"bytes"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key := deriveCacheKey([]byte("ajan-özel-anahtar-materyali"))
	if len(key) != 32 {
		t.Fatalf("anahtar 32 bayt olmalı, %d", len(key))
	}
	plain := []byte(`{"version":3,"rules":[{"id":"tckn"}]}`)

	sealed, err := sealCache(key, plain)
	if err != nil {
		t.Fatalf("sealCache: %v", err)
	}
	if !hasCacheMagic(sealed) {
		t.Fatal("şifreli çıktı magic taşımıyor")
	}
	if bytes.Contains(sealed, []byte("tckn")) {
		t.Fatal("düz metin şifreli çıktıda görünüyor")
	}

	opened, err := openCache(key, sealed)
	if err != nil {
		t.Fatalf("openCache: %v", err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatalf("round-trip uyuşmuyor:\n%s\n%s", opened, plain)
	}
}

func TestOpenWrongKeyFails(t *testing.T) {
	sealed, _ := sealCache(deriveCacheKey([]byte("anahtar-A")), []byte("veri"))
	if _, err := openCache(deriveCacheKey([]byte("anahtar-B")), sealed); err == nil {
		t.Fatal("yanlış anahtarla çözme başarılı olmamalı")
	}
}

func TestPlaintextNotDetectedAsMagic(t *testing.T) {
	if hasCacheMagic([]byte(`{"version":1}`)) {
		t.Fatal("düz JSON yanlışlıkla şifreli sayıldı")
	}
}
