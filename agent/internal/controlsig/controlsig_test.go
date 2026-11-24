package controlsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Ortak vektör: server/internal/ctrlsign/ctrlsign_test.go ile aynı.
const (
	vecPolMsg = "linuxdlp-control-v1\npolicy\n\"agent-1\"\n\"42\"\n\"2026-11-24T10:00:00Z\"\n\"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae\""
	vecCmdMsg = "linuxdlp-control-v1\ncommand\n\"agent-1\"\n\"shutdown\"\n\"c1\"\n\"2026-11-24T10:00:00Z\"\n\"\"\n\"\"\n\"\"\n\"\"\n\"\""
	vecPub    = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
	vecCmdSig = "xME6fEAe8yXUoNr/CsvOaOx1BsaW8hjX9MUeNimUDIQHJyNNf7mPi9XxL7o/znXVzw1QBNsSAF025MVVxOQ2Bw=="
)

var t0 = time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)

func newKey(seedByte byte) (ed25519.PrivateKey, string) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	k := ed25519.NewKeyFromSeed(seed)
	return k, base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

func sign(k ed25519.PrivateKey, msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k, msg))
}

func TestVectorParity(t *testing.T) {
	if got := string(PolicyMessage("agent-1", 42, t0, []byte("foo"))); got != vecPolMsg {
		t.Fatalf("policy msg: %q", got)
	}
	c := Command{AgentID: "agent-1", Command: "shutdown", CommandID: "c1", IssuedAt: t0}
	if got := string(CommandMessage(c)); got != vecCmdMsg {
		t.Fatalf("cmd msg: %q", got)
	}
	pin := Pin{Path: filepath.Join(t.TempDir(), "control_pub.pem")}
	if err := pin.Set(vecPub); err != nil {
		t.Fatal(err)
	}
	if err := pin.VerifyCommand("agent-1", c, vecCmdSig); err != nil {
		t.Fatalf("sunucu imzası ajanda doğrulanmadı: %v", err)
	}
}

func TestVerifyCommandTable(t *testing.T) {
	k, pubB64 := newKey(1)
	_, otherPub := newKey(77)
	base := Command{AgentID: "a1", Command: "shutdown", CommandID: "c", IssuedAt: t0}
	good := sign(k, CommandMessage(base))
	tamper := base
	tamper.Command = "restart"
	otherAgent := base
	otherAgent.AgentID = "a2"
	otherAgentSig := sign(k, CommandMessage(otherAgent))

	cases := []struct {
		name   string
		pin    string // "" → pin yok
		cmd    Command
		sig    string
		wantOK bool
	}{
		{"geçerli", pubB64, base, good, true},
		{"değiştirilmiş payload", pubB64, tamper, good, false},
		{"yanlış anahtar", otherPub, base, good, false},
		{"eksik imza", pubB64, base, "", false},
		{"başka agent_id'ye ait imza", pubB64, otherAgent, otherAgentSig, false}, // agentID a1 beklenirken
		{"pin yok", "", base, good, false},
		{"bozuk base64", pubB64, base, "!!!", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pin := Pin{Path: filepath.Join(t.TempDir(), "p.pem")}
			if tc.pin != "" {
				if err := pin.Set(tc.pin); err != nil {
					t.Fatal(err)
				}
			}
			err := pin.VerifyCommand("a1", tc.cmd, tc.sig)
			if (err == nil) != tc.wantOK {
				t.Fatalf("beklenen ok=%v, hata=%v", tc.wantOK, err)
			}
		})
	}
}

func envFor(k ed25519.PrivateKey, pub, agent string, version int64, payload string) PolicyEnvelope {
	return PolicyEnvelope{
		Payload: base64.StdEncoding.EncodeToString([]byte(payload)), AgentID: agent,
		Version: version, IssuedAt: t0, PublicKey: pub,
		Signature: sign(k, PolicyMessage(agent, version, t0, []byte(payload))),
	}
}

func TestPolicyTOFUAndMonotonic(t *testing.T) {
	dir := t.TempDir()
	mk := func() *PolicyGate {
		return &PolicyGate{Pin: Pin{Path: filepath.Join(dir, "control_pub.pem")},
			StatePath: filepath.Join(dir, "policy_state.json"),
			Now:       func() time.Time { return t0 }}
	}
	k, pub := newKey(1)
	k2, pub2 := newKey(50)
	v := t0.UnixMicro()

	g := mk()
	// TOFU: ilk anahtar sabitlenir.
	if _, pinned, err := g.Open(envFor(k, pub, "a1", v, `{"a":1}`), "a1"); err != nil || !pinned {
		t.Fatalf("ilk kabul/pin: pinned=%v err=%v", pinned, err)
	}
	// Farklı anahtar (kendi imzasıyla tutarlı olsa bile) reddedilir.
	if _, _, err := g.Open(envFor(k2, pub2, "a1", v+1, `{"a":2}`), "a1"); err == nil {
		t.Fatal("farklı anahtar kabul edildi")
	}
	// Pin'li anahtarla ama zarfta farklı public_key iddiası: reddedilir.
	if _, _, err := g.Open(envFor(k, pub2, "a1", v+1, `{"a":2}`), "a1"); err == nil {
		t.Fatal("pin uyuşmazlığı kabul edildi")
	}
	// Aynı sürüm idempotent kabul; yeni sürüm kabul.
	if _, _, err := g.Open(envFor(k, pub, "a1", v, `{"a":1}`), "a1"); err != nil {
		t.Fatalf("aynı sürüm reddedildi: %v", err)
	}
	if _, _, err := g.Open(envFor(k, pub, "a1", v+10, `{"a":3}`), "a1"); err != nil {
		t.Fatal(err)
	}
	// Yeniden başlatma simülasyonu: yeni gate, durum diskten; eski sürüm reddedilir.
	g2 := mk()
	if _, _, err := g2.Open(envFor(k, pub, "a1", v+5, `{"a":9}`), "a1"); err == nil || !strings.Contains(err.Error(), "geri alınamaz") {
		t.Fatalf("sürüm düşürme kabul edildi: %v", err)
	}
	if _, _, err := g2.Open(envFor(k, pub, "a1", v+10, `{"a":3}`), "a1"); err != nil {
		t.Fatalf("kayıtlı sürüm yeniden kabul edilmeliydi: %v", err)
	}
	// Başka ajana ait zarf, değiştirilmiş payload, eksik imza, ileri tarihli sürüm.
	if _, _, err := g2.Open(envFor(k, pub, "a2", v+11, `{}`), "a1"); err == nil {
		t.Fatal("başka ajanın zarfı kabul edildi")
	}
	e := envFor(k, pub, "a1", v+11, `{"a":4}`)
	e.Payload = base64.StdEncoding.EncodeToString([]byte(`{"rules":[]}`))
	if _, _, err := g2.Open(e, "a1"); err == nil {
		t.Fatal("değiştirilmiş payload kabul edildi")
	}
	e = envFor(k, pub, "a1", v+12, `{}`)
	e.Signature = ""
	if _, _, err := g2.Open(e, "a1"); err == nil {
		t.Fatal("imzasız zarf kabul edildi")
	}
	future := t0.Add(48 * time.Hour).UnixMicro()
	if _, _, err := g2.Open(envFor(k, pub, "a1", future, `{}`), "a1"); err == nil {
		t.Fatal("ileri tarihli sürüm kabul edildi")
	}
}
