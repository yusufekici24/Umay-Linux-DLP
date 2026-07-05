package kerb

import (
	"encoding/base64"
	"errors"
	"os"
	"sync"

	"github.com/jcmturner/gokrb5/v8/keytab"
)

type Provider struct {
	mu      sync.RWMutex
	kt      *keytab.Keytab
	enabled bool
	source  string
}

func New() *Provider { return &Provider{} }

func (p *Provider) SetFromBase64(b64 string) error {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return errors.New("keytab base64 çözümlenemedi")
	}
	return p.setBytes(raw, "db")
}

func (p *Provider) SetFromFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return p.setBytes(raw, "file")
}

func (p *Provider) setBytes(raw []byte, source string) error {
	kt := keytab.New()
	if err := kt.Unmarshal(raw); err != nil {
		return errors.New("keytab geçersiz: " + err.Error())
	}
	p.mu.Lock()
	p.kt = kt
	p.source = source
	p.mu.Unlock()
	return nil
}

func (p *Provider) SetEnabled(v bool) {
	p.mu.Lock()
	p.enabled = v
	p.mu.Unlock()
}

func (p *Provider) Ready() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.enabled && p.kt != nil
}

func (p *Provider) Keytab() *keytab.Keytab {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.kt
}

func (p *Provider) Source() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.source
}
