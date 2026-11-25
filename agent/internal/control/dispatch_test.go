package control

import (
	"crypto/ed25519"
	"encoding/base64"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/linuxdlp/agent/internal/audit"
	"github.com/linuxdlp/agent/internal/controlsig"
	"github.com/linuxdlp/agent/pkg/apitypes"
)

type fakeReporter struct {
	mu     sync.Mutex
	events []apitypes.Event
}

func (f *fakeReporter) Send(e apitypes.Event) {
	f.mu.Lock()
	f.events = append(f.events, e)
	f.mu.Unlock()
}

func TestDispatchSignatureTable(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	now := time.Now().UTC()

	signed := func(k ed25519.PrivateKey, agent string, mutate func(*apitypes.AgentCommand)) apitypes.AgentCommand {
		c := apitypes.AgentCommand{Command: apitypes.CmdReportHealth, CommandID: "x", IssuedAt: now, AgentID: agent}
		msg := controlsig.CommandMessage(controlsig.Command{AgentID: agent, Command: "report_health", CommandID: "x", IssuedAt: now})
		c.CtrlSig = base64.StdEncoding.EncodeToString(ed25519.Sign(k, msg))
		if mutate != nil {
			mutate(&c)
		}
		return c
	}

	cases := []struct {
		name    string
		pin     bool
		cmd     apitypes.AgentCommand
		wantOK  bool
		wantMsg string
	}{
		{"geçerli", true, signed(priv, "me", nil), true, ""},
		{"değiştirilmiş komut", true, signed(priv, "me", func(c *apitypes.AgentCommand) { c.Command = apitypes.CmdShutdown }), false, "imza"},
		{"yanlış anahtar", true, signed(otherPriv, "me", nil), false, "imza"},
		{"eksik imza", true, signed(priv, "me", func(c *apitypes.AgentCommand) { c.CtrlSig = "" }), false, "imza"},
		{"başka agent_id'ye ait", true, signed(priv, "baska", nil), false, "ait değil"},
		{"pin yok", false, signed(priv, "me", nil), false, "sabitlenmemiş"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			al, err := audit.New(filepath.Join(dir, "audit.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer al.Close()
			rep := &fakeReporter{}
			h := New(al, rep, Options{DataDir: dir, AgentID: func() string { return "me" }})
			if tc.pin {
				if err := h.pin.Set(pubB64); err != nil {
					t.Fatal(err)
				}
			}
			h.Dispatch(tc.cmd)
			if len(rep.events) != 1 {
				t.Fatalf("olay sayısı %d", len(rep.events))
			}
			d := rep.events[0].Details
			if (d["success"] == "true") != tc.wantOK {
				t.Fatalf("success=%s message=%s", d["success"], d["message"])
			}
			if !tc.wantOK && !strings.Contains(d["message"], tc.wantMsg) {
				t.Fatalf("mesaj %q, beklenen %q", d["message"], tc.wantMsg)
			}
		})
	}
}
