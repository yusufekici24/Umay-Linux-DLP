package usernotify

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/linuxdlp/agent/internal/localnotify"
	"github.com/rs/zerolog"
)

// setupLogger kullanıcı oturumunda tanı için bir günlükçü kurar. Kullanıcı
// oturumunda journald olmadığından, stderr'e ek olarak
// $XDG_RUNTIME_DIR/dlp-agent-notify.log dosyasına da yazar; kullanıcı "neden
// bildirim gelmiyor?" sorusunu bu dosyadan teşhis edebilir.
func setupLogger(runtimeDir string) zerolog.Logger {
	writers := []io.Writer{zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339}}
	if runtimeDir != "" {
		logPath := filepath.Join(runtimeDir, "dlp-agent-notify.log")
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			writers = append(writers, f)
		}
	}
	return zerolog.New(zerolog.MultiLevelWriter(writers...)).With().Timestamp().Logger()
}

// RunDaemon kullanıcı oturumunda (autostart veya systemd --user ile) çalışır.
// Sistem ajanıyla /run/dlp-agent/ipc.sock üzerinden konuşur: yalnızca bu uid'e
// yönlendirilmiş bildirimleri gösterir, gerekçe yanıtlarını ve pano metnini ajana yollar. Sistem ajanı (dlp-agent kullanıcısı)
// kullanıcının DISPLAY/DBUS oturumuna erişemediğinden bu ayrım gereklidir.
func RunDaemon() int {
	sess := detectSession()
	lg := setupLogger(sess.RuntimeDir)

	// xdg autostart ve systemd --user aynı anda başlatabilir; tek örnek kilidi
	// çift bildirimi önler.
	if !acquireSingleInstance(sess.RuntimeDir) {
		lg.Info().Msg("zaten çalışan bir bildirim göstericisi var, bu örnek çıkıyor")
		return 0
	}

	lg.Info().
		Str("session_type", sess.Type).
		Str("runtime_dir", sess.RuntimeDir).
		Str("dbus", sess.DBusAddr).
		Bool("wayland", sess.WaylandDisp != "").
		Bool("x11", sess.X11Display != "").
		Str("socket", localnotify.SocketPath).
		Msg("LinuxDLP bildirim göstericisi başlatıldı")

	deliv, desc := pickDelivery(sess.env())
	if deliv == nil {
		lg.Error().Msg("bildirim yöntemi bulunamadı — 'notify-send' (libnotify-bin) veya 'gdbus' (glib2) kurun")
		return 1
	}
	lg.Info().Str("method", desc).Msg("bildirim teslim yöntemi seçildi")

	dialog := pickJustifyDialog(sess.env())
	if dialog == nil {
		lg.Warn().Msg("gerekçe diyaloğu için zenity/kdialog bulunamadı — justify eylemi bu oturumda etkileşimsiz")
	}
	clip := newClipboardReader(sess)

	// Ajan henüz başlamamış/yeniden başlıyor olabilir: bağlanana kadar dene.
	for {
		c, err := localnotify.Dial(localnotify.SocketPath)
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		lg.Info().Msg("ajan IPC bağlantısı kuruldu")
		serve(lg, c, deliv, dialog, clip)
		c.Close()
		lg.Warn().Msg("ajan IPC bağlantısı koptu, yeniden denenecek")
		time.Sleep(3 * time.Second)
	}
}

// serve tek bir ajan bağlantısını bitene kadar işler. Ajan yalnızca bu
// kullanıcının (SO_PEERCRED) olaylarını yollar; daemon'un ek denetimi gerekmez.
func serve(lg zerolog.Logger, c *localnotify.Client, deliv *delivery, dialog *justifyDialog, clip *clipboardReader) {
	stop := make(chan struct{})
	defer close(stop)
	for {
		m, err := c.Recv()
		if err != nil {
			return
		}
		switch m.T {
		case localnotify.TypeHello:
			if m.Clipboard {
				if clip == nil {
					lg.Warn().Msg("pano izleme istendi ama xclip/xsel/wl-paste bulunamadı — pano denetimi bu oturumda yok")
				} else {
					go clip.run(lg, stop, func(text string) {
						_ = c.Send(localnotify.Msg{T: localnotify.TypeClipboard, Text: text})
					})
				}
			}
		case localnotify.TypeNotify:
			note := localnotify.Notification{Title: m.Title, Body: m.Body, Urgency: m.Urgency}
			if err := deliv.show(note); err != nil {
				lg.Warn().Err(err).Str("title", note.Title).Msg("bildirim gösterilemedi")
			} else {
				lg.Info().Str("title", note.Title).Msg("bildirim gösterildi")
			}
		case localnotify.TypeJustify:
			go handleJustifyRequest(lg, c, dialog, m)
		}
	}
}

// RunTest tek bir test bildirimi göstererek bildirim hattının (oturum tespiti +
// teslim) çalışıp çalışmadığını doğrular. 'dlp-agent --notify-test' ile çağrılır.
func RunTest() int {
	sess := detectSession()
	deliv, desc := pickDelivery(sess.env())
	if deliv == nil {
		fmt.Fprintln(os.Stderr, "HATA: notify-send (libnotify-bin) veya gdbus (glib2) bulunamadı")
		return 1
	}
	note := localnotify.Notification{
		Title: "LinuxDLP — Güvenlik Uyarısı",
		Body: "Yasaklı içerik tespit edildi: T.C. Kimlik Numarası\n" +
			"Dosya: /home/" + currentUser() + "/Masaüstü/dlptest.docx\n" +
			"Uygulanan işlem: İşlem kayıt altına alındı ve yöneticiye bildirildi.\n\n" +
			fmt.Sprintf("(Test bildirimi — oturum: %s, yöntem: %s)", sess.Type, desc),
		Urgency: "critical",
	}
	if err := deliv.show(note); err != nil {
		fmt.Fprintf(os.Stderr, "HATA: bildirim gösterilemedi (%s): %v\n", desc, err)
		fmt.Fprintf(os.Stderr, "Oturum: tip=%s dbus=%s runtime=%s\n", sess.Type, sess.DBusAddr, sess.RuntimeDir)
		return 1
	}
	fmt.Printf("Test bildirimi gönderildi.\n  Oturum türü: %s\n  Yöntem: %s\n", sess.Type, desc)
	return 0
}

// currentUser test bildiriminde örnek yol için kullanıcı adını döner.
func currentUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "kullanici"
}
