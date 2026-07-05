package usernotify

import (
	"os"
	"path/filepath"
	"syscall"
)

// acquireSingleInstance bildirim göstericisinin oturumda yalnızca tek örnek
// çalışmasını sağlar. Hem xdg autostart hem systemd --user aynı anda
// başlatabileceğinden, bu kilit olmadan kullanıcı her uyarıyı iki kez görürdü.
// Kilit alınamazsa (başka örnek çalışıyor) false döner. Alınırsa dosya
// tanıtıcısı kasıtlı olarak açık bırakılır; kilit süreç ömrü boyunca tutulur.
func acquireSingleInstance(runtimeDir string) bool {
	if runtimeDir == "" {
		return true // kilit konumu yoksa engelleme
	}
	lockPath := filepath.Join(runtimeDir, "dlp-agent-notify.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return true // kilitlenemiyorsa daemon'u yine de çalıştır
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return false
	}
	return true
}
