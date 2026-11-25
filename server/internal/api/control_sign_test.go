package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/linuxdlp/server/internal/ctrlsign"
)

func TestSignedPayloadsVerify(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	old := controlSigner
	controlSigner = ctrlsign.NewSigner(priv)
	defer func() { controlSigner = old }()
	pub := priv.Public().(ed25519.PublicKey)
	verify := func(msg []byte, sigB64 string) bool {
		sig, _ := base64.StdEncoding.DecodeString(sigB64)
		return ed25519.Verify(pub, msg, sig)
	}

	// Komut: hedef ajana bağlı; başka agent_id ile doğrulanamaz.
	raw := buildCommandPayload("agent-A", "quarantine_delete", "cid", nil, "stored-1")
	var c struct {
		Command, CommandID, AgentID, Target string
		IssuedAt                            time.Time `json:"issued_at"`
		CtrlSig                             string    `json:"ctrl_sig"`
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	b, _ := json.Marshal(m)
	_ = json.Unmarshal(b, &c)
	cm := ctrlsign.Command{AgentID: m["agent_id"].(string), Command: "quarantine_delete", CommandID: "cid", IssuedAt: c.IssuedAt, Target: "stored-1"}
	if !verify(ctrlsign.CommandMessage(cm), c.CtrlSig) {
		t.Fatal("komut imzası doğrulanamadı")
	}
	cm.AgentID = "agent-B"
	if verify(ctrlsign.CommandMessage(cm), c.CtrlSig) {
		t.Fatal("başka ajan adına doğrulanmamalı")
	}

	// Politika zarfı.
	env := signPolicyEnvelope("agent-A", agentPolicy{Version: 3}, time.Now().UTC()).(policyEnvelope)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	if !verify(ctrlsign.PolicyMessage("agent-A", env.Version, env.IssuedAt, payload), env.Signature) {
		t.Fatal("politika imzası doğrulanamadı")
	}
}
