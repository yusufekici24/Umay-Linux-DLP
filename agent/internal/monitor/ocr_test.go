package monitor

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
)

// O8: kurallar yalnızca ilk 500 karaktere değil tam metne uygulanmalı.
func TestOCRRulesApplyBeyond500Chars(t *testing.T) {
	var mu sync.Mutex
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got += string(b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng := policy.New("", "")
	eng.Update(apitypes.Policy{Rules: []apitypes.PolicyRule{{
		ID: "late-rule", Type: apitypes.EventFileTransfer, Pattern: "GIZLI-ANAHTAR", Action: apitypes.ActionLog,
	}}})
	rep := reporter.New(srv.URL, "a1", srv.Client(), reporter.Config{BatchSize: 10, FlushSeconds: 1, MaxQueueSize: 10})
	rep.Start()

	text := "ornek@example.com " + strings.Repeat("x ", 400) + "GIZLI-ANAHTAR"
	if err := NewOCRScanner(eng, rep).analyzeText(text, "/tmp/x.png", nil); err != nil {
		t.Fatal(err)
	}
	rep.Stop()

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(got, "late-rule") {
		t.Fatalf("500. karakterden sonraki eşleşme yakalanmadı: %s", got)
	}
}
