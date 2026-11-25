package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/linuxdlp/agent/internal/audit"
	"github.com/linuxdlp/agent/internal/controlsig"
)

func TestOpenPolicy(t *testing.T) {
	dir := t.TempDir()
	al, err := audit.New(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	baseFile := filepath.Join(dir, "baseline.json")
	_ = os.WriteFile(baseFile, []byte(`[{"id":"b1","type":"file_create","pattern":"x","action":"block"}]`), 0o600)
	c := &controlState{
		gate:         &controlsig.PolicyGate{Pin: controlsig.Pin{Path: filepath.Join(dir, "pub.pem")}, StatePath: filepath.Join(dir, "st.json")},
		audit:        al,
		baselineFile: baseFile,
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	body := func(payload string) []byte {
		now := time.Now().UTC()
		v := now.UnixMicro()
		b, _ := json.Marshal(controlsig.PolicyEnvelope{
			Payload: base64.StdEncoding.EncodeToString([]byte(payload)), AgentID: "me", Version: v, IssuedAt: now,
			PublicKey: base64.StdEncoding.EncodeToString(pub),
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv,
				controlsig.PolicyMessage("me", v, now, []byte(payload)))),
		})
		return b
	}

	// Boş (ama imzalı) politika: taban kurallar korunur.
	p, err := c.openPolicy(body(`{"version":1,"rules":[],"exclusions":[]}`), "me")
	if err != nil || len(p.Rules) != 1 || p.Rules[0].ID != "b1" {
		t.Fatalf("taban uygulanmadı: %+v %v", p.Rules, err)
	}
	// İmzasız (eski biçim) yanıt reddedilir.
	if _, err := c.openPolicy([]byte(`{"version":1,"rules":[],"exclusions":[]}`), "me"); err == nil {
		t.Fatal("imzasız politika kabul edildi")
	}
	// Başka ajana ait zarf reddedilir.
	if _, err := c.openPolicy(body(`{}`), "baska"); err == nil {
		t.Fatal("başka ajanın politikası kabul edildi")
	}
}
