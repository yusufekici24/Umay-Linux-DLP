package monitor

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
)

// O10: IPC'den gelen pano metni ScanText + politika motoruna ulaşır ve olay
// peer uid ile üretilir.
func TestClipboardHandleReachesPolicy(t *testing.T) {
	var mu sync.Mutex
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got += string(b)
		mu.Unlock()
	}))
	defer srv.Close()
	eng := policy.New("", "")
	eng.Update(apitypes.Policy{Rules: []apitypes.PolicyRule{{
		ID: "clip-rule", Type: apitypes.EventFileTransfer, Pattern: "GIZLI", Action: apitypes.ActionLog,
	}}})
	rep := reporter.New(srv.URL, "a1", srv.Client(), reporter.Config{BatchSize: 10, FlushSeconds: 1, MaxQueueSize: 10})
	rep.Start()
	m := NewClipboardMonitor(eng, rep, nil)
	// 500. karakterden sonra eşleşme + e-posta (ScanText) → tam metin değerlendirilmeli.
	m.handle(4242, "ornek@example.com "+strings.Repeat("x ", 400)+"GIZLI")
	m.handle(4243, "hassas yok")
	rep.Stop()
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(got, "clip-rule") || !strings.Contains(got, `"uid":"4242"`) {
		t.Fatalf("olay uid/kural ile üretilmedi: %s", got)
	}
	if strings.Contains(got, "4243") {
		t.Fatal("eşleşmeyen metin olay üretti")
	}
}

func TestEventUID(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x.txt")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getuid())
	cases := []struct {
		name string
		d    map[string]string
		uid  uint32
		ok   bool
	}{
		{"uid alanı öncelikli", map[string]string{"uid": "1234", "path": f}, 1234, true},
		{"dosya sahibi", map[string]string{"path": f}, me, true},
		{"bilinmeyen kullanıcı", map[string]string{"user": "yok-boyle-kullanici-xx"}, 0, false},
		{"sistem olayı", map[string]string{"remote_addr": "1.2.3.4"}, 0, false},
		{"geçersiz uid", map[string]string{"uid": "abc"}, 0, false},
	}
	for _, tc := range cases {
		uid, ok := eventUID(tc.d)
		if ok != tc.ok || (ok && uid != tc.uid) {
			t.Errorf("%s: (%d,%v), beklenen (%d,%v)", tc.name, uid, ok, tc.uid, tc.ok)
		}
	}
}
