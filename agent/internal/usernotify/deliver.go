package usernotify

import (
	"fmt"
	"os/exec"

	"github.com/linuxdlp/agent/internal/localnotify"
)

// delivery bir bildirimi kullanıcı masaüstünde gösterir. Hem X11 hem Wayland'da
// çalışır; ikisinde de masaüstü ortamının org.freedesktop.Notifications sunucusu
// (GNOME Shell, KDE Plasma vb.) kullanılır.
type delivery struct {
	kind string // "notify-send" | "gdbus"
	bin  string
	env  []string
}

// pickDelivery mevcut araçlara göre en uygun teslim yöntemini seçer:
//   - notify-send (libnotify-bin): tercih edilen, basit.
//   - gdbus (glib2): libnotify yoksa fallback; neredeyse her masaüstünde bulunur
//     ve doğrudan D-Bus Notify çağrısı yapar (harici paket gerektirmez).
//
// İkisi de yoksa nil döner (daemon hata loglar ve çıkar).
func pickDelivery(env []string) (*delivery, string) {
	if p, err := exec.LookPath("notify-send"); err == nil {
		return &delivery{kind: "notify-send", bin: p, env: env}, "notify-send (libnotify)"
	}
	if p, err := exec.LookPath("gdbus"); err == nil {
		return &delivery{kind: "gdbus", bin: p, env: env}, "gdbus (org.freedesktop.Notifications)"
	}
	return nil, ""
}

// urgencyByte FDO bildirim önceliğini byte'a çevirir (low=0, normal=1, critical=2).
func urgencyByte(urgency string) string {
	switch urgency {
	case "low":
		return "0"
	case "critical":
		return "2"
	default:
		return "1"
	}
}

// show bildirimi seçilen yöntemle gösterir.
func (d *delivery) show(note localnotify.Notification) error {
	title := note.Title
	if title == "" {
		title = "LinuxDLP"
	}
	urgency := note.Urgency
	if urgency == "" {
		urgency = "normal"
	}

	var cmd *exec.Cmd
	switch d.kind {
	case "notify-send":
		cmd = exec.Command(d.bin,
			"-a", "LinuxDLP",
			"-u", urgency,
			"-t", "12000",
			"-i", "security-high",
			title, note.Body)
	case "gdbus":
		// Notify(app_name s, replaces_id u, app_icon s, summary s, body s,
		//        actions as, hints a{sv}, expire_timeout i)
		hints := fmt.Sprintf("{'urgency': <byte %s>}", urgencyByte(urgency))
		cmd = exec.Command(d.bin, "call", "--session",
			"--dest", "org.freedesktop.Notifications",
			"--object-path", "/org/freedesktop/Notifications",
			"--method", "org.freedesktop.Notifications.Notify",
			"LinuxDLP", "0", "security-high", title, note.Body,
			"[]", hints, "12000")
	default:
		return fmt.Errorf("bilinmeyen teslim yöntemi: %s", d.kind)
	}
	cmd.Env = d.env
	return cmd.Run()
}
