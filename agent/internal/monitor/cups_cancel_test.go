package monitor

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
)

func TestCUPSBlockCancelsJob(t *testing.T) {
	eng := policy.New("", "")
	eng.Update(apitypes.Policy{Rules: []apitypes.PolicyRule{{
		ID: "r1", Type: apitypes.EventFileTransfer, Pattern: "gizli", Action: apitypes.ActionBlock,
	}}})
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	rep := reporter.New(srv.URL, "a1", srv.Client(), reporter.Config{BatchSize: 10, FlushSeconds: 1, MaxQueueSize: 10})
	rep.Start()
	defer rep.Stop()
	m := NewCUPSMonitor(eng, rep)
	m.runCmd = func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}

	dir := t.TempDir()
	ctl := filepath.Join(dir, "c00042")
	os.WriteFile(ctl, []byte("job-name gizli rapor.pdf\njob-originating-user-name ali\n"), 0o600)
	m.analyzeSpoolControl(ctl)
	m.analyzeSpoolControl(ctl) // ikinci tarama tekrar iptal etmemeli
	if len(calls) != 1 || calls[0] != "cancel 42" {
		t.Fatalf("calls=%v", calls)
	}
}
