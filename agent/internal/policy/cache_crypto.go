package policy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
)

// Politika disk cache'i AES-256-GCM ile şifrelenir (ISO 27001 A.8.24). Cache
// hassas kurum verisi içermese de (politika kuralları/regex'ler) at-rest
// koruma sağlar ve kurcalamaya karşı bütünlük (GCM) sunar.
//
// Anahtar, ajanın kendi mTLS özel anahtarından türetilir (SHA-256). Böylece
// ayrı bir anahtar yönetimi gerekmez ve cache yalnızca bu ajan kimliğine
// bağlıdır; yeniden enrollment (anahtar değişimi) durumunda cache çözülemezse
// ajan politikayı sunucudan yeniden çeker (zarif bozulma).

// cacheMagic şifreli cache dosyasını düz JSON'dan ayırt eder.
var cacheMagic = []byte("DLPC1\x00")

// deriveCacheKey, anahtar materyalinden 32 baytlık AES anahtarı türetir.
func deriveCacheKey(material []byte) []byte {
	sum := sha256.Sum256(material)
	return sum[:]
}

// deriveCacheKeyFromFile, verilen özel anahtar dosyasının içeriğinden cache
// anahtarı türetir. Dosya okunamazsa nil döner (şifreleme devre dışı).
func deriveCacheKeyFromFile(keyPath string) []byte {
	data, err := os.ReadFile(keyPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	return deriveCacheKey(data)
}

// sealCache, düz veriyi AES-256-GCM ile şifreler ve magic+nonce+ciphertext döner.
func sealCache(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(cacheMagic)+len(nonce)+len(plaintext)+aead.Overhead())
	out = append(out, cacheMagic...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, nil), nil
}

// openCache, sealCache çıktısını çözer.
func openCache(key, blob []byte) ([]byte, error) {
	if !hasCacheMagic(blob) {
		return nil, errors.New("şifreli cache değil")
	}
	body := blob[len(cacheMagic):]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(body) < ns {
		return nil, errors.New("şifreli cache çok kısa")
	}
	return aead.Open(nil, body[:ns], body[ns:], nil)
}

// hasCacheMagic, blob'un şifreli cache imzasını taşıyıp taşımadığını söyler.
func hasCacheMagic(blob []byte) bool {
	if len(blob) < len(cacheMagic) {
		return false
	}
	for i := range cacheMagic {
		if blob[i] != cacheMagic[i] {
			return false
		}
	}
	return true
}
