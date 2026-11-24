package usernotify

import (
	"hash/fnv"
	"os/exec"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

const maxClipboard = 1 << 20

// clipboardReader kullanıcı oturumunda panoyu okur (O10: eskiden root servis
// oturum ortamı olmadan okumaya çalışıyordu). Tarama/politika ajanda kalır.
type clipboardReader struct {
	read     func() string
	interval time.Duration
}

func newClipboardReader(sess sessionInfo) *clipboardReader {
	order := []string{"xclip", "xsel", "wl-paste"}
	if sess.Type == "wayland" {
		order = []string{"wl-paste", "xclip", "xsel"}
	}
	env := sess.env()
	for _, tool := range order {
		if _, err := exec.LookPath(tool); err != nil {
			continue
		}
		var args []string
		switch tool {
		case "xclip":
			args = []string{"-selection", "clipboard", "-o"}
		case "xsel":
			args = []string{"--clipboard", "--output"}
		default:
			args = []string{"--no-newline"}
		}
		return &clipboardReader{interval: time.Second, read: func() string {
			cmd := exec.Command(tool, args...)
			cmd.Env = env
			out, err := cmd.Output() // boş pano / metin dışı içerik de hata verir; normal
			if err != nil {
				return ""
			}
			if len(out) > maxClipboard {
				out = out[:maxClipboard]
			}
			return strings.TrimSpace(string(out))
		}}
	}
	return nil
}

// run pano değiştikçe metni send'e verir; stop kapanınca biter.
func (r *clipboardReader) run(lg zerolog.Logger, stop <-chan struct{}, send func(string)) {
	lg.Info().Msg("pano izleme başlatıldı (kullanıcı oturumu)")
	t := time.NewTicker(r.interval)
	defer t.Stop()
	var last uint64
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			text := r.read()
			if text == "" {
				continue
			}
			h := fnv.New64a()
			_, _ = h.Write([]byte(text))
			if sum := h.Sum64(); sum != last {
				last = sum
				send(text)
			}
		}
	}
}
