package updatesig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
)

const (
	testVer = "1.4.0"
	testSHA = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00"
)

func TestSignVerifyRoundtrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := Sign(priv, testVer, testSHA)

	// Doğru (sürüm, sha) → geçerli.
	parsed, err := ParsePublicKey([]byte(base64.StdEncoding.EncodeToString(pub)))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(parsed, CanonicalMessage(testVer, testSHA), mustDecode(t, sig)) {
		t.Fatal("geçerli imza doğrulanmalıydı")
	}

	// Değiştirilmiş SHA → imza geçersiz olmalı.
	bad := "deadbeef" + testSHA[8:]
	if ed25519.Verify(parsed, CanonicalMessage(testVer, bad), mustDecode(t, sig)) {
		t.Fatal("farklı SHA için imza geçersiz olmalıydı")
	}
	// Değiştirilmiş sürüm → imza geçersiz olmalı.
	if ed25519.Verify(parsed, CanonicalMessage("9.9.9", testSHA), mustDecode(t, sig)) {
		t.Fatal("farklı sürüm için imza geçersiz olmalıydı")
	}
}

// Gömülü release_pubkey.pem: gerçek anahtar gömülüyse Verify çalışır ama
// geçersiz imzayı yine reddeder; placeholder ise ErrNoKey ile fail-closed.
// Her iki durumda da doğrulanmamış update mümkün olmamalı.
func TestEmbeddedKeyRejectsInvalidSignature(t *testing.T) {
	if _, err := PublicKey(); err != nil {
		if !errors.Is(err, ErrNoKey) {
			t.Fatalf("beklenmeyen hata: %v", err)
		}
		// Placeholder durumu: fail-closed olmalı.
		if verr := Verify(testVer, testSHA, "AAAA"); verr == nil {
			t.Fatal("gömülü anahtar yokken Verify reddetmeliydi")
		}
		return
	}
	// Gerçek anahtar gömülü: rastgele/yanlış imza asla geçmemeli.
	if err := Verify(testVer, testSHA, "AAAA"); err == nil {
		t.Fatal("geçersiz imza reddedilmeliydi")
	}
	badSig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := Verify(testVer, testSHA, badSig); err == nil {
		t.Fatal("sıfır imza reddedilmeliydi")
	}
}

func TestParsePublicKeySkipsComments(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	raw := "# yorum satırı\n\n" + base64.StdEncoding.EncodeToString(pub) + "\n"
	got, err := ParsePublicKey([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(pub) {
		t.Fatal("ayrıştırılan anahtar orijinalle eşleşmeli")
	}
}

func mustDecode(t *testing.T, b64 string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
