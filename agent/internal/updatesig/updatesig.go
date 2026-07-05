// Package updatesig, agent auto-update binary'lerinin offline bir release
// anahtarıyla (Ed25519) imzalanıp ajan tarafında doğrulanmasını sağlar.
//
// Tehdit modeli: kontrol kanalı (mTLS WebSocket) ele geçirilse veya araya
// komut enjekte edilebilse bile, saldırgan geçerli bir imza üretemediği için
// keyfi binary yükleyemez. SHA-256 yalnızca indirme bütünlüğünü; imza ise
// KAYNAK GERÇEKLİĞİNİ (authenticity) sağlar. Private key asla sunucuda veya
// ajanda bulunmaz — yalnızca çevrimdışı release sürecinde kullanılır.
package updatesig

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Gömülü release public key. 'make agent-keygen' ile doldurulur. Dosya
// placeholder olduğu sürece PublicKey() ErrNoKey döner ve uzaktan güncelleme
// FAIL-CLOSED olur (reddedilir).
//
//go:embed release_pubkey.pem
var embeddedPubKey []byte

// ErrNoKey gömülü geçerli bir public key bulunmadığında döner.
var ErrNoKey = errors.New("gömülü release public key yok — uzaktan güncelleme devre dışı (make agent-keygen ile anahtar üretin)")

// CanonicalMessage imzalanan/doğrulanan kanonik mesajı üretir. Hem sürümü hem
// binary SHA-256'sını bağlar; böylece imza belirli bir (sürüm, binary) çiftine
// kilitlenir ve downgrade/karıştırma engellenir. Signer ve verifier bu fonksiyonu
// paylaşmalıdır.
func CanonicalMessage(version, sha256hex string) []byte {
	return []byte("linuxdlp-agent-update\nv=" + strings.TrimSpace(version) +
		"\nsha256=" + strings.ToLower(strings.TrimSpace(sha256hex)))
}

// ParsePublicKey ham PEM/satır içeriğinden Ed25519 public key çözer. İlk boş
// olmayan ve '#' ile başlamayan satır base64 kodlu 32 baytlık anahtardır.
func ParsePublicKey(raw []byte) (ed25519.PublicKey, error) {
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("public key base64 çözülemedi: %w", err)
		}
		if len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key boyutu geçersiz: %d bayt (beklenen %d)", len(b), ed25519.PublicKeySize)
		}
		return ed25519.PublicKey(b), nil
	}
	return nil, ErrNoKey
}

// PublicKey gömülü release public key'ini döner.
func PublicKey() (ed25519.PublicKey, error) {
	return ParsePublicKey(embeddedPubKey)
}

// Verify imzayı gömülü public key ile doğrular. version+sha256 kanonik mesajı
// imzalanmış olmalıdır. Anahtar yoksa veya imza geçersizse hata döner.
func Verify(version, sha256hex, sigBase64 string) error {
	pub, err := PublicKey()
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigBase64))
	if err != nil {
		return fmt.Errorf("imza base64 çözülemedi: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("imza boyutu geçersiz: %d bayt (beklenen %d)", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, CanonicalMessage(version, sha256hex), sig) {
		return errors.New("imza doğrulanamadı — güncelleme reddedildi")
	}
	return nil
}

// Sign release sürecinde (çevrimdışı) kullanılır: kanonik mesajı private key ile
// imzalar ve base64 imza döner.
func Sign(priv ed25519.PrivateKey, version, sha256hex string) string {
	return base64.StdEncoding.EncodeToString(
		ed25519.Sign(priv, CanonicalMessage(version, sha256hex)))
}
