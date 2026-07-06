// Package license, LinuxDLP sunucusunun ticari lisans anahtarlarını Ed25519
// imzasıyla doğrular ve kullanım kapsamını (ajan sayısı, süre) uygular.
//
// Tehdit modeli: lisans dosyası müşteri sunucusunda durur; imza, dosyanın
// yalnızca lisans veren tarafından (çevrimdışı private key ile) üretilmiş
// olmasını garanti eder. Private key asla sunucuya veya repoya konmaz —
// yalnızca lisans üretim sürecinde (tools/licensegen) kullanılır.
//
// Fail-closed davranışı: geçerli lisans yoksa sunucu ÇALIŞMAYA DEVAM EDER
// ancak demo modda kalır (en fazla DemoMaxAgents ajan). Süresi dolan
// lisansta mevcut ajanlar izlenmeye devam eder (görünürlük kaybı, bir DLP
// ürününde lisans cezasından daha büyük risktir) fakat yeni ajan kaydı
// reddedilir.
package license

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// DemoMaxAgents lisanssız (demo) modda izin verilen en fazla ajan sayısı.
const DemoMaxAgents = 3

// Gömülü lisans doğrulama public key'i. 'make license-keygen' ile doldurulur.
// Placeholder olduğu sürece hiçbir lisans doğrulanamaz ve sunucu demo modda
// kalır.
//
//go:embed license_pubkey.pem
var embeddedPubKey []byte

// ErrNoKey gömülü geçerli bir public key bulunmadığında döner.
var ErrNoKey = errors.New("gömülü lisans public key yok — make license-keygen ile üretin")

// License imzalı lisans anahtarının payload içeriğidir.
type License struct {
	LicenseID string    `json:"license_id"`
	Customer  string    `json:"customer"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxAgents int       `json:"max_agents"`
	Modules   []string  `json:"modules,omitempty"`
}

// Expired lisansın verilen ana göre süresinin dolup dolmadığını söyler.
func (l *License) Expired(now time.Time) bool {
	return now.After(l.ExpiresAt)
}

// envelope diskteki .lic dosyasının biçimidir. Signature, base64 çözülmüş
// payload baytları üzerinden hesaplanır; böylece JSON kanonikleştirme
// sorunu oluşmaz (imzalanan baytlar aynen taşınır).
type envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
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

// PublicKey gömülü lisans public key'ini döner.
func PublicKey() (ed25519.PublicKey, error) {
	return ParsePublicKey(embeddedPubKey)
}

// Encode lisansı imzalayıp .lic dosya içeriği üretir (licensegen kullanır).
func Encode(priv ed25519.PrivateKey, lic *License) ([]byte, error) {
	payload, err := json.Marshal(lic)
	if err != nil {
		return nil, err
	}
	env := envelope{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)),
	}
	return json.MarshalIndent(env, "", "  ")
}

// Decode .lic içeriğini verilen public key ile doğrulayıp lisansı döner.
func Decode(raw []byte, pub ed25519.PublicKey) (*License, error) {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("lisans dosyası çözülemedi: %w", err)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("payload base64 çözülemedi: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, fmt.Errorf("imza base64 çözülemedi: %w", err)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, payload, sig) {
		return nil, errors.New("lisans imzası doğrulanamadı")
	}
	var lic License
	if err := json.Unmarshal(payload, &lic); err != nil {
		return nil, fmt.Errorf("lisans payload çözülemedi: %w", err)
	}
	if lic.MaxAgents <= 0 || lic.Customer == "" || lic.ExpiresAt.IsZero() {
		return nil, errors.New("lisans alanları eksik (customer/max_agents/expires_at)")
	}
	return &lic, nil
}

// Manager diskteki lisans dosyasını yükler, doğrular ve eşzamanlı erişime
// güvenli durum sorguları sunar.
type Manager struct {
	mu      sync.RWMutex
	path    string
	lic     *License // nil → demo mod
	loadErr error    // son yükleme hatası (dosya yoksa nil)
}

// NewManager verilen yoldaki lisansı yükleyerek yöneticiyi oluşturur.
// Dosya yoksa veya doğrulanamazsa sunucu demo modda çalışır; bu bir
// başlatma hatası DEĞİLDİR.
func NewManager(path string) *Manager {
	m := &Manager{path: path}
	m.Reload()
	return m
}

// Path lisans dosyasının beklendiği yolu döner.
func (m *Manager) Path() string { return m.path }

// Reload lisans dosyasını diskten yeniden yükler.
func (m *Manager) Reload() error {
	raw, err := os.ReadFile(m.path)
	if err != nil {
		m.mu.Lock()
		m.lic = nil
		if os.IsNotExist(err) {
			m.loadErr = nil // dosya yok → sessizce demo mod
		} else {
			m.loadErr = err
		}
		m.mu.Unlock()
		return m.loadErrLocked()
	}
	pub, err := PublicKey()
	if err != nil {
		m.mu.Lock()
		m.lic, m.loadErr = nil, err
		m.mu.Unlock()
		return err
	}
	lic, err := Decode(raw, pub)
	m.mu.Lock()
	m.lic, m.loadErr = lic, err
	m.mu.Unlock()
	return err
}

func (m *Manager) loadErrLocked() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.loadErr
}

// Current geçerli lisansı döner; demo modda nil döner.
func (m *Manager) Current() *License {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lic
}

// Status API/panelde gösterilen lisans durumu.
type Status struct {
	Status    string     `json:"status"` // licensed | expired | demo
	Customer  string     `json:"customer,omitempty"`
	LicenseID string     `json:"license_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	MaxAgents int        `json:"max_agents"`
	Detail    string     `json:"detail,omitempty"`
}

// StatusNow anlık lisans durumunu üretir.
func (m *Manager) StatusNow(now time.Time) Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.lic == nil {
		st := Status{Status: "demo", MaxAgents: DemoMaxAgents}
		if m.loadErr != nil {
			st.Detail = m.loadErr.Error()
		}
		return st
	}
	st := Status{
		Status:    "licensed",
		Customer:  m.lic.Customer,
		LicenseID: m.lic.LicenseID,
		ExpiresAt: &m.lic.ExpiresAt,
		MaxAgents: m.lic.MaxAgents,
	}
	if m.lic.Expired(now) {
		st.Status = "expired"
		st.Detail = "lisans süresi doldu — yeni ajan kaydı kapalı, mevcut ajanlar izlenmeye devam ediyor"
	}
	return st
}

// EnrollCheck yeni bir ajan kaydına izin verilip verilmediğini denetler.
// activeAgents, revoke edilmemiş kayıtlı ajan sayısıdır.
func (m *Manager) EnrollCheck(activeAgents int64, now time.Time) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.lic == nil {
		if activeAgents >= DemoMaxAgents {
			return fmt.Errorf("demo mod: en fazla %d ajan kaydedilebilir — lisans edinin", DemoMaxAgents)
		}
		return nil
	}
	if m.lic.Expired(now) {
		return errors.New("lisans süresi dolmuş — yeni ajan kaydı için lisansı yenileyin")
	}
	if activeAgents >= int64(m.lic.MaxAgents) {
		return fmt.Errorf("lisans ajan limiti (%d) dolu — kapsamı genişletin", m.lic.MaxAgents)
	}
	return nil
}
