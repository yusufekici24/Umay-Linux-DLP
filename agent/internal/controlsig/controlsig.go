// Package controlsig, sunucunun kontrol imza anahtarıyla (Ed25519) imzaladığı
// politika belgesini ve komutları ajan tarafında doğrular (O12).
//
// Anahtar ilk kayıtta sabitlenir (TOFU, DataDir/control_pub.pem); sonradan gelen
// farklı anahtar reddedilir. Anahtar rotasyonu bilinçli olarak YOK: değiştirmek
// için ajan yeniden kaydedilir (enroll pin'i üzerine yazar) ya da control_pub.pem
// elle silinip sonraki imzalı politikada yeniden sabitlenir (geçiş yolu).
//
// Kanonik mesaj biçimi server/internal/ctrlsign ile BİREBİR aynıdır.
package controlsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

var (
	ErrNoPin       = errors.New("kontrol imza anahtarı henüz sabitlenmemiş")
	ErrPinMismatch = errors.New("sunucunun kontrol imza anahtarı sabitlenen anahtardan farklı")
)

func canon(kind string, fields ...string) []byte {
	var b strings.Builder
	b.WriteString("linuxdlp-control-v1\n" + kind)
	for _, f := range fields {
		b.WriteString("\n" + strconv.Quote(f))
	}
	return []byte(b.String())
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func PolicyMessage(agentID string, version int64, issuedAt time.Time, payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return canon("policy", agentID, strconv.FormatInt(version, 10), ts(issuedAt), hex.EncodeToString(sum[:]))
}

// Command imzalanan komut alanları.
type Command struct {
	AgentID, Command, CommandID string
	IssuedAt                    time.Time
	Target, DownloadURL         string
	ExpectedSHA, TargetVer      string
	ReleaseSig                  string
}

func CommandMessage(c Command) []byte {
	return canon("command", c.AgentID, c.Command, c.CommandID, ts(c.IssuedAt),
		c.Target, c.DownloadURL, c.ExpectedSHA, c.TargetVer, c.ReleaseSig)
}

func verify(pub ed25519.PublicKey, msg []byte, sigB64 string) error {
	if sigB64 == "" {
		return errors.New("imza eksik")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("imza biçimi geçersiz")
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("imza doğrulanamadı")
	}
	return nil
}

func parseKey(b64 string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("kontrol public key biçimi geçersiz")
	}
	return ed25519.PublicKey(b), nil
}

// Pin sabitlenmiş sunucu kontrol anahtarının dosyası (DataDir/control_pub.pem).
type Pin struct{ Path string }

func (p Pin) Load() (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(p.Path)
	if os.IsNotExist(err) {
		return nil, ErrNoPin
	}
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if s := strings.TrimSpace(line); s != "" && !strings.HasPrefix(s, "#") {
			return parseKey(s)
		}
	}
	return nil, ErrNoPin
}

// Set anahtarı (geçerliyse) 0600 ile yazar; enroll mevcut pin'in üzerine yazar.
func (p Pin) Set(b64 string) error {
	if _, err := parseKey(b64); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.Path), 0o750); err != nil {
		return err
	}
	return writeAtomic(p.Path, []byte("# LinuxDLP sunucu kontrol imza anahtarı (TOFU ile sabitlendi)\n"+strings.TrimSpace(b64)+"\n"))
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// VerifyCommand komutu sabitlenmiş anahtarla doğrular. Pin yoksa reddeder
// (fail-closed; pin ilk kayıtta ya da ilk imzalı politikada oluşur).
func (p Pin) VerifyCommand(agentID string, c Command, sig string) error {
	pub, err := p.Load()
	if err != nil {
		return err
	}
	if c.AgentID == "" || c.AgentID != agentID {
		return fmt.Errorf("komut bu ajana ait değil (agent_id=%q)", c.AgentID)
	}
	return verify(pub, CommandMessage(c), sig)
}

// PolicyEnvelope sunucunun GET /policies/active yanıtı.
type PolicyEnvelope struct {
	Payload   string    `json:"payload"` // base64(politika JSON), bayt-tam
	AgentID   string    `json:"agent_id"`
	Version   int64     `json:"version"`
	IssuedAt  time.Time `json:"issued_at"`
	Signature string    `json:"signature"`
	PublicKey string    `json:"public_key"`
}

// maxFutureSkew: ileri tarihli sürüm, monoton sayacı kalıcı olarak ileri atıp
// ajanı gerçek politikalara kapatamasın diye üst sınır.
const maxFutureSkew = 24 * time.Hour

// PolicyGate politika zarflarını doğrular ve sürüm monotonluğunu diskte tutar.
type PolicyGate struct {
	Pin       Pin
	StatePath string // DataDir/policy_state.json
	Now       func() time.Time

	mu   sync.Mutex
	last int64
	read bool
}

func (g *PolicyGate) loadLast() {
	if g.read {
		return
	}
	g.read = true
	var st struct {
		Version int64 `json:"version"`
	}
	if raw, err := os.ReadFile(g.StatePath); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	g.last = st.Version
}

// Open zarfı doğrular; başarılıysa politika baytlarını döner. pinnedNow true
// ise anahtar bu çağrıda (geçiş yolu: pin'siz mevcut ajan) sabitlenmiştir.
// Aynı sürüm tekrar gelirse idempotent kabul edilir; daha eski reddedilir.
func (g *PolicyGate) Open(env PolicyEnvelope, agentID string) (payload []byte, pinnedNow bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.loadLast()

	if env.AgentID == "" || env.AgentID != agentID {
		return nil, false, fmt.Errorf("politika bu ajana ait değil (agent_id=%q)", env.AgentID)
	}
	payload, derr := base64.StdEncoding.DecodeString(env.Payload)
	if derr != nil || len(payload) == 0 {
		return nil, false, errors.New("politika payload'ı çözülemedi")
	}
	msg := PolicyMessage(env.AgentID, env.Version, env.IssuedAt, payload)

	pub, lerr := g.Pin.Load()
	switch {
	case errors.Is(lerr, ErrNoPin):
		cand, perr := parseKey(env.PublicKey)
		if perr != nil {
			return nil, false, perr
		}
		if verr := verify(cand, msg, env.Signature); verr != nil {
			return nil, false, verr
		}
		if serr := g.Pin.Set(env.PublicKey); serr != nil {
			return nil, false, fmt.Errorf("anahtar sabitlenemedi: %w", serr)
		}
		pinnedNow = true
	case lerr != nil:
		return nil, false, lerr
	default:
		if env.PublicKey != "" {
			if cand, perr := parseKey(env.PublicKey); perr != nil || !cand.Equal(pub) {
				return nil, false, ErrPinMismatch
			}
		}
		if verr := verify(pub, msg, env.Signature); verr != nil {
			return nil, false, verr
		}
	}

	now := time.Now()
	if g.Now != nil {
		now = g.Now()
	}
	if env.Version < g.last {
		return nil, pinnedNow, fmt.Errorf("politika sürümü geri alınamaz (gelen %d < kayıtlı %d)", env.Version, g.last)
	}
	if env.Version > now.Add(maxFutureSkew).UnixMicro() {
		return nil, pinnedNow, errors.New("politika sürümü gelecekte (sunucu saati hatalı olabilir)")
	}
	if env.Version > g.last {
		g.last = env.Version
		b, _ := json.Marshal(map[string]int64{"version": env.Version})
		if werr := writeAtomic(g.StatePath, b); werr != nil {
			log.Warn().Err(werr).Msg("politika sürüm durumu diske yazılamadı (geri alma koruması yeniden başlatmaya kadar bellekte)")
		}
	}
	return payload, pinnedNow, nil
}
