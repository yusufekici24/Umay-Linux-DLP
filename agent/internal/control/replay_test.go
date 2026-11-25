package control

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/linuxdlp/agent/pkg/apitypes"
)

func freshCmd(id string) apitypes.AgentCommand {
	return apitypes.AgentCommand{
		Command:   apitypes.CmdRestart,
		CommandID: id,
		IssuedAt:  time.Now(),
	}
}

func TestReplayGuard_DedupRejectsSecondUse(t *testing.T) {
	g := newReplayGuard("")
	cmd := freshCmd("abc-1")

	if err := g.admit(cmd, true); err != nil {
		t.Fatalf("ilk komut kabul edilmeliydi: %v", err)
	}
	if err := g.admit(cmd, true); err == nil {
		t.Fatal("aynı command_id ikinci kez reddedilmeliydi (replay)")
	}
}

func TestReplayGuard_ExpiredRejected(t *testing.T) {
	g := newReplayGuard("")
	cmd := apitypes.AgentCommand{
		Command:   apitypes.CmdRestart,
		CommandID: "old-1",
		IssuedAt:  time.Now().Add(-10 * time.Minute), // maxAge=2dk
	}
	if err := g.admit(cmd, true); err == nil {
		t.Fatal("süresi dolmuş komut reddedilmeliydi")
	}
}

func TestReplayGuard_FutureRejected(t *testing.T) {
	g := newReplayGuard("")
	cmd := apitypes.AgentCommand{
		Command:   apitypes.CmdRestart,
		CommandID: "future-1",
		IssuedAt:  time.Now().Add(10 * time.Minute), // maxSkew=1dk
	}
	if err := g.admit(cmd, true); err == nil {
		t.Fatal("gelecekte üretilmiş komut reddedilmeliydi")
	}
}

func TestReplayGuard_RequireFreshMissingFields(t *testing.T) {
	g := newReplayGuard("")

	noTS := apitypes.AgentCommand{Command: apitypes.CmdUpdate, CommandID: "u-1"}
	if err := g.admit(noTS, true); err == nil {
		t.Fatal("issued_at eksik yüksek etkili komut reddedilmeliydi")
	}

	noID := apitypes.AgentCommand{Command: apitypes.CmdUpdate, IssuedAt: time.Now()}
	if err := g.admit(noID, true); err == nil {
		t.Fatal("command_id eksik yüksek etkili komut reddedilmeliydi")
	}
}

func TestReplayGuard_LowImpactAllowsMissingFields(t *testing.T) {
	g := newReplayGuard("")
	cmd := apitypes.AgentCommand{Command: apitypes.CmdReportHealth}
	if err := g.admit(cmd, false); err != nil {
		t.Fatalf("düşük etkili komut alanlar eksik olsa da kabul edilmeliydi: %v", err)
	}
}

func TestReplayGuard_RateLimit(t *testing.T) {
	g := newReplayGuard("")
	// Token kovası 5 ile başlar; benzersiz/taze komutlarla hızla tüketilince
	// reddetmeye başlamalı.
	rejected := false
	for i := 0; i < 10; i++ {
		cmd := apitypes.AgentCommand{
			Command:   apitypes.CmdReportHealth,
			CommandID: time.Now().Format("150405.000000000") + string(rune('a'+i)),
			IssuedAt:  time.Now(),
		}
		if err := g.admit(cmd, false); err != nil {
			rejected = true
			break
		}
	}
	if !rejected {
		t.Fatal("hız sınırı kısa sürede çok sayıda komutu reddetmeliydi")
	}
}

func TestReplayGuard_PersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay_seen.json")
	cmd := apitypes.AgentCommand{Command: apitypes.CmdRestart, CommandID: "p-1", IssuedAt: time.Now()}
	if err := newReplayGuard(path).admit(cmd, true); err != nil {
		t.Fatal(err)
	}
	// "Yeniden başlatma": yeni guard aynı dosyadan yüklenir.
	if err := newReplayGuard(path).admit(cmd, true); err == nil {
		t.Fatal("yeniden başlatmadan sonra replay kabul edildi")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("dosya izni: %v %v", fi, err)
	}
}

func TestReplayGuard_PersistTTLAndCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.json")
	g := newReplayGuard(path)
	g.seen["old"] = time.Now().Add(-time.Hour) // TTL (15dk) dolmuş
	g.seen["fresh"] = time.Now()
	g.persist()
	g2 := newReplayGuard(path)
	if _, ok := g2.seen["old"]; ok {
		t.Fatal("TTL'i dolan kayıt yüklendi")
	}
	if _, ok := g2.seen["fresh"]; !ok {
		t.Fatal("taze kayıt yüklenmedi")
	}
	for i := 0; i < maxSeenEntries+50; i++ {
		g.seen[fmt.Sprintf("id-%d", i)] = time.Now()
	}
	g.persist()
	if len(g.seen) > maxSeenEntries {
		t.Fatalf("boyut sınırı aşıldı: %d", len(g.seen))
	}
}
