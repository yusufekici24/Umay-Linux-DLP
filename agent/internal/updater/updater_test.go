package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linuxdlp/agent/internal/updatesig"
)

type env struct {
	dir, bin string
	priv     ed25519.PrivateKey
	cfg      Config
	restarts int
	healthy  bool
}

func newEnv(t *testing.T, current string) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{dir: filepath.Join(root, "update"), bin: filepath.Join(root, "dlp-agent"), healthy: true}
	_ = os.MkdirAll(filepath.Join(e.dir, "staged"), 0o700)
	_ = os.WriteFile(e.bin, []byte("OLD"), 0o755)
	pub, priv, _ := ed25519.GenerateKey(nil)
	e.priv = priv
	var clock time.Time = time.Unix(1000, 0)
	e.cfg = Config{
		Dir: e.dir, BinaryPath: e.bin,
		Verify: func(v, sha, sig string) error {
			b, err := base64.StdEncoding.DecodeString(sig)
			if err != nil || !ed25519.Verify(pub, updatesig.CanonicalMessage(v, sha), b) {
				return errors.New("imza geçersiz")
			}
			return nil
		},
		CurrentVersion: func() (string, error) { return current, nil },
		Restart:        func() error { e.restarts++; return nil },
		Health: func() error {
			// Yeni binary ("NEW") yerindeyken sağlık e.healthy'ye bağlı; geri alınca sağlıklı.
			if b, _ := os.ReadFile(e.bin); string(b) == "NEW" && !e.healthy {
				return errors.New("503")
			}
			return nil
		},
		Sleep: func(d time.Duration) { clock = clock.Add(d) },
		Now:   func() time.Time { return clock },
	}
	return e
}

func (e *env) request(t *testing.T, version, content string, mutate func(*Request)) {
	sum := sha256.Sum256([]byte(content))
	sha := hex.EncodeToString(sum[:])
	req := Request{Version: version, SHA256: sha, Signature: updatesig.Sign(e.priv, version, sha)}
	if mutate != nil {
		mutate(&req)
	}
	_ = os.WriteFile(filepath.Join(e.dir, StagedName), []byte(content), 0o600)
	b, _ := json.Marshal(req)
	_ = os.WriteFile(filepath.Join(e.dir, RequestName), b, 0o600)
}

func (e *env) binary() string { b, _ := os.ReadFile(e.bin); return string(b) }

func (e *env) result(t *testing.T) Result {
	var r Result
	b, err := os.ReadFile(filepath.Join(e.dir, ResultName))
	if err != nil {
		t.Fatal("result.json yok")
	}
	_ = json.Unmarshal(b, &r)
	return r
}

func TestRun(t *testing.T) {
	t.Run("başarılı", func(t *testing.T) {
		e := newEnv(t, "1.2.0")
		e.request(t, "1.2.1", "NEW", nil)
		if err := Run(e.cfg); err != nil {
			t.Fatal(err)
		}
		if e.binary() != "NEW" || e.restarts != 1 || !e.result(t).Success {
			t.Fatalf("bin=%s restarts=%d", e.binary(), e.restarts)
		}
		if bak, _ := os.ReadFile(e.bin + ".bak"); string(bak) != "OLD" {
			t.Fatal("yedek yok")
		}
		if _, err := os.Stat(filepath.Join(e.dir, RequestName)); err == nil {
			t.Fatal("istek dosyası silinmedi")
		}
	})

	for _, tc := range []struct {
		name, current, target string
		mutate                func(*Request)
		wantMsg               string
	}{
		{"eşit sürüm", "1.2.0", "1.2.0", nil, "yeni değil"},
		{"eski sürüm (downgrade)", "1.2.0", "1.1.9", nil, "yeni değil"},
		{"imza bozuk", "1.2.0", "1.2.1", func(r *Request) { r.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64)) }, "imza"},
		{"imza eksik", "1.2.0", "1.2.1", func(r *Request) { r.Signature = "" }, "eksik"},
		{"sürüm imzadan sonra değiştirildi", "1.2.0", "1.2.1", func(r *Request) { r.Version = "9.9.9" }, "imza"},
		{"sha imzadan sonra değiştirildi", "1.2.0", "1.2.1", func(r *Request) { r.SHA256 = strings.Repeat("0", 64) }, "imza"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.current)
			e.request(t, tc.target, "NEW", tc.mutate)
			if err := Run(e.cfg); err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("beklenen hata %q, alınan %v", tc.wantMsg, err)
			}
			if e.binary() != "OLD" || e.restarts != 0 || e.result(t).Success {
				t.Fatal("reddedilen güncelleme binary'yi değiştirdi")
			}
		})
	}

	t.Run("hazırlanan binary imzalıdan farklı", func(t *testing.T) {
		e := newEnv(t, "1.2.0")
		e.request(t, "1.2.1", "NEW", nil)
		_ = os.WriteFile(filepath.Join(e.dir, StagedName), []byte("EVIL"), 0o600)
		if err := Run(e.cfg); err == nil || !strings.Contains(err.Error(), "SHA-256") {
			t.Fatalf("hata: %v", err)
		}
		if e.binary() != "OLD" {
			t.Fatal("binary değişti")
		}
	})

	t.Run("staged sembolik bağ", func(t *testing.T) {
		e := newEnv(t, "1.2.0")
		e.request(t, "1.2.1", "NEW", nil)
		target := filepath.Join(t.TempDir(), "x")
		_ = os.WriteFile(target, []byte("NEW"), 0o600)
		p := filepath.Join(e.dir, StagedName)
		_ = os.Remove(p)
		_ = os.Symlink(target, p)
		if err := Run(e.cfg); err == nil {
			t.Fatal("sembolik bağ kabul edildi")
		}
	})

	t.Run("sağlık başarısız → geri alma", func(t *testing.T) {
		e := newEnv(t, "1.2.0")
		e.healthy = false
		e.request(t, "1.2.1", "NEW", nil)
		err := Run(e.cfg)
		if err == nil || !strings.Contains(err.Error(), "önceki sürüme dönüldü") {
			t.Fatalf("hata: %v", err)
		}
		if e.binary() != "OLD" {
			t.Fatalf("geri alınmadı: %s", e.binary())
		}
		if e.restarts != 2 { // güncelleme + geri alma
			t.Fatalf("restarts=%d", e.restarts)
		}
		if e.result(t).Success {
			t.Fatal("başarısız sonuç yazılmalıydı")
		}
	})
}
