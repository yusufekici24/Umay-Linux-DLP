package localnotify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

const NotifyDir = "/run/dlp-agent/notifications"

const maxAge = 2 * time.Minute

type Notification struct {
	Title   string `json:"title"`
	Body    string `json:"body"`
	Urgency string `json:"urgency"`
	Time    string `json:"time"`
}

type Notifier struct {
	mu     sync.Mutex
	lastGC time.Time
}

func New() *Notifier {
	ensureDir()
	return &Notifier{}
}

// ensureDir bildirim dizinini oluşturur ve umask'tan bağımsız olarak diğer
// kullanıcıların (masaüstü oturumundaki notify daemon) okuyabilmesi için
// 0755 izinlerini açıkça uygular. Sistem servisi UMask=0077 ile çalıştığından
// MkdirAll tek başına 0700 üretir ve kullanıcı oturumu dizine giremez.
func ensureDir() bool {
	if err := os.MkdirAll(NotifyDir, 0o755); err != nil {
		log.Warn().Err(err).Str("dir", NotifyDir).Msg("bildirim dizini oluşturulamadı")
		return false
	}
	// /run/dlp-agent ve alt dizinin traverse edilebilmesi için 0755 zorla.
	_ = os.Chmod(filepath.Dir(NotifyDir), 0o755)
	_ = os.Chmod(NotifyDir, 0o755)
	return true
}

func (n *Notifier) Send(title, body string) {
	if n == nil {
		return
	}
	note := Notification{
		Title:   title,
		Body:    body,
		Urgency: "critical",
		Time:    time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(note)
	if err != nil {
		return
	}
	if !ensureDir() {
		return
	}
	name := filepath.Join(NotifyDir, fmt.Sprintf("%d.json", time.Now().UnixNano()))
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		log.Warn().Err(err).Msg("yerel bildirim yazılamadı")
		return
	}
	// UMask=0077 nedeniyle dosya 0600 oluşur; masaüstü oturumundaki notify
	// daemon (farklı kullanıcı) okuyabilsin diye 0644'e zorla.
	_ = os.Chmod(tmp, 0o644)
	_ = os.Rename(tmp, name)
	n.gc()
}

func (n *Notifier) gc() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if time.Since(n.lastGC) < 30*time.Second {
		return
	}
	n.lastGC = time.Now()
	entries, err := os.ReadDir(NotifyDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(NotifyDir, e.Name()))
		}
	}
}
