package usernotify

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/localnotify"
	"github.com/rs/zerolog"
)

func readJustifyRequest(path string) (localnotify.JustifyRequest, bool) {
	var req localnotify.JustifyRequest
	data, err := os.ReadFile(path)
	if err != nil {
		return req, false
	}
	if err := json.Unmarshal(data, &req); err != nil || req.ID == "" {
		return req, false
	}
	return req, true
}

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

// watchJustifyRequests istek dizinini izler ve diyalogları gösterir. RunDaemon
// içinden bir goroutine olarak çağrılır.
func watchJustifyRequests(lg zerolog.Logger, env []string) {
	dialog := pickJustifyDialog(env)
	if dialog == nil {
		lg.Warn().Msg("gerekçe diyaloğu için zenity/kdialog bulunamadı — justify eylemi bu oturumda etkileşimsiz")
	}

	seen := map[string]bool{}
	// Açılışta mevcut (eski) istekleri görülmüş say.
	if entries, err := os.ReadDir(localnotify.JustifyReqDir); err == nil {
		for _, e := range entries {
			seen[e.Name()] = true
		}
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	gcCounter := 0
	for range ticker.C {
		// ~2 dakikada bir eski istek/yanıt dosyalarını temizle.
		if gcCounter++; gcCounter >= 60 {
			gcCounter = 0
			localnotify.GCJustify()
		}
		entries, err := os.ReadDir(localnotify.JustifyReqDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if seen[name] || filepath.Ext(name) != ".json" {
				continue
			}
			seen[name] = true
			if dialog == nil {
				continue
			}
			go handleJustifyRequest(lg, dialog, filepath.Join(localnotify.JustifyReqDir, name))
		}
		if len(seen) > 128 {
			present := map[string]bool{}
			for _, e := range entries {
				present[e.Name()] = true
			}
			for k := range seen {
				if !present[k] {
					delete(seen, k)
				}
			}
		}
	}
}

func handleJustifyRequest(lg zerolog.Logger, dialog *justifyDialog, path string) {
	req, ok := readJustifyRequest(path)
	if !ok {
		return
	}
	text, provided := dialog.ask(req)
	resp := localnotify.JustifyResponse{
		ID:            req.ID,
		Justification: text,
		Provided:      provided,
	}
	if err := localnotify.WriteJustifyResponse(resp); err != nil {
		lg.Warn().Err(err).Msg("gerekçe yanıtı yazılamadı")
		return
	}
	lg.Info().Str("id", req.ID).Bool("provided", provided).Msg("gerekçe yanıtı verildi")
}
