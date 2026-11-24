package main

import (
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	agentconfig "github.com/linuxdlp/agent/internal/config"
	"github.com/linuxdlp/agent/internal/policy"
)

// K9: kayıt hata dönse de başlangıç mantığı süreci sonlandırmaz, son bilinen
// kimliği verir ve izleme (varsayılan bayraklarla) başlatılabilir.
func TestInitialRegisterOffline(t *testing.T) {
	dir := t.TempDir()
	fail := func() (string, error) { return "", errors.New("sunucu yok") }

	id, ok := initialRegister(fail, dir)
	if ok || id != "" {
		t.Fatalf("ilk kurulum çevrimdışı: id=%q ok=%v", id, ok)
	}
	// Çevrimdışıyken izleme kararı: varsayılan bayraklar dosya izlemeyi açar.
	if !policy.DefaultFeatureFlags().FileMonitoring() {
		t.Fatal("varsayılan politikada dosya izleme kapalı")
	}

	if id, ok = initialRegister(func() (string, error) { return "agent-1", nil }, dir); !ok || id != "agent-1" {
		t.Fatalf("kayıt: %q %v", id, ok)
	}
	if id, ok = initialRegister(fail, dir); ok || id != "agent-1" {
		t.Fatalf("önbellekteki kimlik beklenirdi: %q %v", id, ok)
	}
}

func TestRetryRegisterEventuallySucceeds(t *testing.T) {
	n := 0
	id := retryRegister(func() (string, error) {
		n++
		if n < 3 {
			return "", errors.New("yok")
		}
		return "agent-2", nil
	}, func() time.Duration { return 0 }, func(time.Duration) {}, t.TempDir())
	if id != "agent-2" || n != 3 {
		t.Fatalf("id=%q n=%d", id, n)
	}
}

// O5: SIGHUP süreci öldürmez; reloadConfig geçerli config'i yeniler, geçersizse eskiyi korur.
func TestSIGHUPReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write := func(url string) {
		y := "server:\n  url: " + url + "\ntls:\n  ca_cert: /a\n  cert: /b\n  key: /c\nagent:\n  data_dir: " + dir + "\n  log_dir: " + dir + "\n"
		if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("https://one.example:8443")
	c, err := agentconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var cur atomic.Pointer[agentconfig.Config]
	cur.Store(c)

	hup := make(chan os.Signal, 1)
	signalNotifyHUP(hup)
	write("https://two.example:8443")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hup:
	case <-time.After(2 * time.Second):
		t.Fatal("SIGHUP alınmadı")
	}
	if !reloadConfig(path, &cur) || cur.Load().Server.URL != "https://two.example:8443" {
		t.Fatalf("config yenilenmedi: %q", cur.Load().Server.URL)
	}

	os.WriteFile(path, []byte("server: [bozuk"), 0o600)
	if reloadConfig(path, &cur) || cur.Load().Server.URL != "https://two.example:8443" {
		t.Fatal("geçersiz config eskisini bozdu")
	}
}

func signalNotifyHUP(c chan os.Signal) { signal.Notify(c, syscall.SIGHUP) }
