// Package secret, veritabanında saklanan hassas ayar değerlerini (SMTP/LDAP
// parolaları, Kerberos keytab) AES-256-GCM ile şifreler. ISO 27001 A.8.24
// (kriptografi) ve sızma testi "secrets at rest" bulgusuna karşı koruma sağlar.
//
// Tasarım ilkeleri:
//   - DecryptSecret düz metin (legacy) değerleri olduğu gibi döndürür; bu yüzden
//     tüm ayar okumalarında güvenle çağrılabilir (geriye dönük uyumlu).
//   - EncryptSecret boş veya zaten şifreli değeri tekrar şifrelemez (idempotent).
//   - Init başarısız olursa sunucu başlamaz (fail-closed); Enc/Dec yardımcıları
//     yalnızca birim testlerinde kutu olmadan düz metne düşer.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
)

// secretPrefix şifreli değerleri düz metinden ayırt eder (versiyonlu).
const secretPrefix = "enc:v1:"

type box struct {
	aead cipher.AEAD
}

var (
	defaultBox *box
	mu         sync.RWMutex
)

// Init master anahtarı yükler. Öncelik sırası:
//  1. DLP_SECRET_KEY ortam değişkeni (32 baytlık base64 veya hex)
//  2. keyFile dosyası
//  3. yoksa üretip keyFile'a 0600 izinle yazar
func Init(keyFile string) error {
	key, err := loadOrCreateKey(keyFile)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	mu.Lock()
	defaultBox = &box{aead: aead}
	mu.Unlock()
	log.Info().Msg("sır şifreleme etkin (AES-256-GCM)")
	return nil
}

// Enabled şifrelemenin başlatılıp başlatılmadığını bildirir.
func Enabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return defaultBox != nil
}

func loadOrCreateKey(keyFile string) ([]byte, error) {
	if env := os.Getenv("DLP_SECRET_KEY"); env != "" {
		return decodeKey(strings.TrimSpace(env))
	}
	if data, err := os.ReadFile(keyFile); err == nil {
		if k, derr := decodeKey(strings.TrimSpace(string(data))); derr == nil {
			return k, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if keyFile != "" {
		enc := base64.StdEncoding.EncodeToString(key)
		if err := os.WriteFile(keyFile, []byte(enc), 0o600); err != nil {
			// Anahtar kalıcı olmazsa yeniden başlatmada şifreli sırlar çözülemez.
			return nil, fmt.Errorf("sır anahtarı dosyaya yazılamadı (%s): %w", keyFile, err)
		}
	}
	return key, nil
}

func decodeKey(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(s) == 32 {
		return []byte(s), nil
	}
	return nil, errors.New("master anahtar 32 baytlık base64/hex olmalı")
}

// EncryptSecret düz metni şifreler. Boş veya zaten şifreli değer olduğu gibi
// döner. Kutu yoksa düz metin döner (uyarı loglanır).
func EncryptSecret(plaintext string) string {
	if plaintext == "" || strings.HasPrefix(plaintext, secretPrefix) {
		return plaintext
	}
	mu.RLock()
	b := defaultBox
	mu.RUnlock()
	if b == nil {
		log.Warn().Msg("sır şifreleme devre dışı, değer düz metin saklanıyor")
		return plaintext
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return plaintext
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return secretPrefix + base64.StdEncoding.EncodeToString(ct)
}

// DecryptSecret şifreli değeri çözer. Şifreli değilse (legacy düz metin) veya
// çözülemezse değeri olduğu gibi döner.
func DecryptSecret(value string) string {
	if !strings.HasPrefix(value, secretPrefix) {
		return value
	}
	mu.RLock()
	b := defaultBox
	mu.RUnlock()
	if b == nil {
		return value
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, secretPrefix))
	if err != nil {
		return value
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return value
	}
	pt, err := b.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		log.Warn().Err(err).Msg("sır çözülemedi (master anahtar değişmiş olabilir)")
		return value
	}
	return string(pt)
}

// SecretSettingKeys şifrelenmesi gereken ayar anahtarlarıdır.
var SecretSettingKeys = map[string]bool{
	"smtp_password":       true,
	"ldap_bind_password":  true,
	"kerberos_keytab_b64": true,
	"webhook_token":       true,
	"webhook_headers":     true, // genelde Authorization token'ı içerir
}

// IsSecretKey verilen ayar anahtarının şifrelenmesi gerekip gerekmediğini söyler.
func IsSecretKey(key string) bool {
	return SecretSettingKeys[key]
}
