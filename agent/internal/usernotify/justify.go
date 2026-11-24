package usernotify

import (
	"os/exec"
	"strings"

	"github.com/linuxdlp/agent/internal/localnotify"
	"github.com/rs/zerolog"
)

// Justify diyalog köprüsü (per-user daemon tarafı): sistem ajanının yazdığı
// gerekçe isteklerini izler, kullanıcıya metin girişli bir diyalog gösterir
// (zenity/kdialog) ve yanıtı ajanın okuyacağı yanıt dizinine yazar.

// justifyDialog kullanılabilir bir grafik diyalog aracı bulur.
type justifyDialog struct {
	kind string // "zenity" | "kdialog"
	bin  string
	env  []string
}

func pickJustifyDialog(env []string) *justifyDialog {
	if p, err := exec.LookPath("zenity"); err == nil {
		return &justifyDialog{kind: "zenity", bin: p, env: env}
	}
	if p, err := exec.LookPath("kdialog"); err == nil {
		return &justifyDialog{kind: "kdialog", bin: p, env: env}
	}
	return nil
}

// ask kullanıcıya gerekçe diyaloğunu gösterir. (justification, provided) döner;
// provided=false → kullanıcı iptal etti veya boş bıraktı.
func (d *justifyDialog) ask(req localnotify.JustifyRequest) (string, bool) {
	prompt := req.Body + "\n\nDevam etmek için lütfen gerekçe girin:"
	var cmd *exec.Cmd
	switch d.kind {
	case "zenity":
		cmd = exec.Command(d.bin,
			"--entry",
			"--title="+req.Title,
			"--text="+prompt,
			"--width=460")
	case "kdialog":
		cmd = exec.Command(d.bin,
			"--title", req.Title,
			"--inputbox", prompt)
	default:
		return "", false
	}
	cmd.Env = d.env
	out, err := cmd.Output()
	if err != nil {
		// Çıkış kodu != 0 → kullanıcı İptal'e bastı.
		return "", false
	}
	text := strings.TrimSpace(string(out))
	if text == "" {
		return "", false
	}
	return text, true
}

func handleJustifyRequest(lg zerolog.Logger, c *localnotify.Client, dialog *justifyDialog, m localnotify.Msg) {
	if dialog == nil {
		// Diyalog yok: boş yanıt yerine açıkça "iptal" bildir.
		_ = c.Send(localnotify.Msg{T: localnotify.TypeJustResp, ID: m.ID})
		return
	}
	text, provided := dialog.ask(localnotify.JustifyRequest{ID: m.ID, Title: m.Title, Body: m.Body, Path: m.Path})
	if err := c.Send(localnotify.Msg{T: localnotify.TypeJustResp, ID: m.ID, Justification: text, Provided: provided}); err != nil {
		lg.Warn().Err(err).Msg("gerekçe yanıtı gönderilemedi")
		return
	}
	lg.Info().Str("id", m.ID).Bool("provided", provided).Msg("gerekçe yanıtı verildi")
}
