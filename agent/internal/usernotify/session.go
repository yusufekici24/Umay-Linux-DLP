package usernotify

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// sessionInfo kullanıcı oturumunun türünü ve masaüstü bildirim sunucusuna
// ulaşmak için gereken ortam değişkenlerini tutar.
type sessionInfo struct {
	Type        string // "wayland", "x11", "tty", "unknown"
	RuntimeDir  string
	DBusAddr    string
	WaylandDisp string
	X11Display  string
}

// detectSession oturum türünü (Wayland/X11) tespit eder ve eksik DBUS/XDG ortam
// değişkenlerini makul varsayılanlarla tamamlar. Böylece daemon hangi yolla
// başlatılırsa başlatılsın (xdg autostart, systemd --user, elle) oturum
// bus'ına ulaşabilir.
func detectSession() sessionInfo {
	s := sessionInfo{
		RuntimeDir:  os.Getenv("XDG_RUNTIME_DIR"),
		DBusAddr:    os.Getenv("DBUS_SESSION_BUS_ADDRESS"),
		WaylandDisp: os.Getenv("WAYLAND_DISPLAY"),
		X11Display:  os.Getenv("DISPLAY"),
		Type:        strings.ToLower(strings.TrimSpace(os.Getenv("XDG_SESSION_TYPE"))),
	}
	if s.RuntimeDir == "" {
		s.RuntimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	if s.DBusAddr == "" {
		// systemd kullanıcı oturumunda bus daima buradadır.
		s.DBusAddr = "unix:path=" + s.RuntimeDir + "/bus"
	}
	if s.Type == "" || s.Type == "unknown" {
		s.Type = inferType(s)
	}
	return s
}

// inferType XDG_SESSION_TYPE yoksa türü ortamdan/logind'den çıkarır.
func inferType(s sessionInfo) string {
	switch {
	case s.WaylandDisp != "":
		return "wayland"
	case s.X11Display != "":
		return "x11"
	default:
		return loginctlType()
	}
}

// loginctlType systemd-logind'den oturum türünü sorar (env yoksa son çare).
func loginctlType() string {
	args := []string{"show-session", "-p", "Type", "--value"}
	if sid := strings.TrimSpace(os.Getenv("XDG_SESSION_ID")); sid != "" {
		args = []string{"show-session", sid, "-p", "Type", "--value"}
	}
	out, err := exec.Command("loginctl", args...).Output()
	if err != nil {
		return "unknown"
	}
	if t := strings.TrimSpace(string(out)); t != "" {
		return strings.ToLower(t)
	}
	return "unknown"
}

// env tespit edilen oturum bilgisini bir ortam değişkeni listesine uygular;
// notify-send/gdbus çocuğu doğru oturum bus'ına ve ekranına bağlanır.
func (s sessionInfo) env() []string {
	env := os.Environ()
	set := func(k, v string) {
		if v == "" {
			return
		}
		prefix := k + "="
		for i, e := range env {
			if strings.HasPrefix(e, prefix) {
				env[i] = prefix + v
				return
			}
		}
		env = append(env, prefix+v)
	}
	set("XDG_RUNTIME_DIR", s.RuntimeDir)
	set("DBUS_SESSION_BUS_ADDRESS", s.DBusAddr)
	set("WAYLAND_DISPLAY", s.WaylandDisp)
	set("DISPLAY", s.X11Display)
	return env
}
