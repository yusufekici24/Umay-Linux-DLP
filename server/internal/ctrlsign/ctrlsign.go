// Package ctrlsign sunucunun ajanlara gönderdiği politika belgesini ve
// komutları Ed25519 "kontrol imza anahtarı" ile imzalar (O12). Ajan bu anahtarın
// public kısmını ilk kayıtta sabitler (TOFU); mTLS kanalına girilse, Redis/DB
// değiştirilse ya da sahte sunucu sertifikası edinilse bile imza üretilemediği
// için boş politika/shutdown ile filo sessizleştirilemez.
//
// Kanonik mesaj biçimi ajandaki agent/internal/controlsig paketiyle BİREBİR
// aynı olmalıdır (iki modülde ortak test vektörü var).
package ctrlsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Signer struct {
	priv ed25519.PrivateKey
}

// LoadOrCreate özel anahtarı okur; yoksa üretip 0600 ile yazar.
func LoadOrCreate(path string) (*Signer, error) {
	if raw, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(raw)
		if blk == nil {
			return nil, fmt.Errorf("%s: PEM çözülemedi", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s: Ed25519 anahtarı değil", path)
		}
		return &Signer{priv: priv}, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return &Signer{priv: priv}, nil
}

// NewSigner testler ve sabit anahtarlar için.
func NewSigner(priv ed25519.PrivateKey) *Signer { return &Signer{priv: priv} }

// PublicKeyB64 ajanın pinlediği biçim: base64 (32 bayt).
func (s *Signer) PublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(s.priv.Public().(ed25519.PublicKey))
}

func canon(kind string, fields ...string) []byte {
	var b strings.Builder
	b.WriteString("linuxdlp-control-v1\n" + kind)
	for _, f := range fields {
		b.WriteString("\n" + strconv.Quote(f))
	}
	return []byte(b.String())
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// PolicyMessage: politika belgesi (bayt-tam payload) + sürüm + zaman + hedef ajan.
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

func (s *Signer) sign(msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))
}

func (s *Signer) SignCommand(c Command) string { return s.sign(CommandMessage(c)) }

func (s *Signer) SignPolicy(agentID string, version int64, issuedAt time.Time, payload []byte) string {
	return s.sign(PolicyMessage(agentID, version, issuedAt, payload))
}
