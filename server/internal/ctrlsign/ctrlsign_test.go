package ctrlsign

import (
	"crypto/ed25519"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"
)

// Ortak test vektörü: agent/internal/controlsig/controlsig_test.go ile aynı
// seed, mesaj ve imza. İki taraftan biri biçimi değiştirirse ikisi de kırılır.
const (
	vecSeed   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	vecPolMsg = "linuxdlp-control-v1\npolicy\n\"agent-1\"\n\"42\"\n\"2026-11-24T10:00:00Z\"\n\"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae\""
	vecCmdMsg = "linuxdlp-control-v1\ncommand\n\"agent-1\"\n\"shutdown\"\n\"c1\"\n\"2026-11-24T10:00:00Z\"\n\"\"\n\"\"\n\"\"\n\"\"\n\"\""
)

func vecSigner(t *testing.T) *Signer {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	return NewSigner(ed25519.NewKeyFromSeed(seed))
}

func TestVectors(t *testing.T) {
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	if got := string(PolicyMessage("agent-1", 42, at, []byte("foo"))); got != vecPolMsg {
		t.Fatalf("policy msg:\n%q", got)
	}
	cmd := Command{AgentID: "agent-1", Command: "shutdown", CommandID: "c1", IssuedAt: at}
	if got := string(CommandMessage(cmd)); got != vecCmdMsg {
		t.Fatalf("cmd msg:\n%q", got)
	}
	s := vecSigner(t)
	sig, _ := base64.StdEncoding.DecodeString(s.SignCommand(cmd))
	if !ed25519.Verify(s.priv.Public().(ed25519.PublicKey), []byte(vecCmdMsg), sig) {
		t.Fatal("imza doğrulanamadı")
	}
	t.Logf("pub=%s cmdsig=%s", s.PublicKeyB64(), s.SignCommand(cmd))
}

func TestLoadOrCreate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k", "control_sign.key")
	a, err := LoadOrCreate(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(p)
	if err != nil || a.PublicKeyB64() != b.PublicKeyB64() {
		t.Fatalf("yeniden yüklemede anahtar değişti: %v", err)
	}
}
