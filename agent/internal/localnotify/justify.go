package localnotify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/rs/zerolog/log"
)

// Justify (gerekçe) köprüsü: sistem ajanı (dlp-agent uid) kullanıcının masaüstü
// oturumuna doğrudan diyalog açamaz (cross-uid D-Bus/DISPLAY). Bu yüzden istek
// bir dosyaya yazılır; per-user daemon diyaloğu gösterir ve yanıtı yanıt
// dizinine yazar. Tek yönlü bildirim köprüsünün iki yönlü hali.
const (
	JustifyReqDir  = "/run/dlp-agent/justify/req"
	JustifyRespDir = "/run/dlp-agent/justify/resp"
	justifyMaxAge  = 5 * time.Minute
)

// JustifyRequest kullanıcıya gösterilecek gerekçe istemi.
type JustifyRequest struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	Path    string `json:"path,omitempty"`
	Time    string `json:"time"`
}

// JustifyResponse kullanıcının verdiği yanıt (daemon yazar, ajan okur).
type JustifyResponse struct {
	ID            string `json:"id"`
	Justification string `json:"justification"`
	Provided      bool   `json:"provided"` // false → kullanıcı iptal etti
	Time          string `json:"time"`
}

func ensureJustifyDirs() bool {
	for _, d := range []string{JustifyReqDir, JustifyRespDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			log.Warn().Err(err).Str("dir", d).Msg("justify dizini oluşturulamadı")
			return false
		}
		_ = os.Chmod(d, 0o755)
	}
	_ = os.Chmod(filepath.Dir(JustifyReqDir), 0o755)
	return true
}

// WriteJustifyRequest istek dosyasını atomik yazar (per-user daemon okur).
func WriteJustifyRequest(req JustifyRequest) error {
	if !ensureJustifyDirs() {
		return fmt.Errorf("justify dizinleri hazır değil")
	}
	req.Time = time.Now().UTC().Format(time.RFC3339)
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	dst := filepath.Join(JustifyReqDir, req.ID+".json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o644)
	return os.Rename(tmp, dst)
}

// ReadJustifyResponse yanıt dosyasını okur ve varsa siler (idempotent tüketim).
func ReadJustifyResponse(id string) (*JustifyResponse, bool) {
	path := filepath.Join(JustifyRespDir, id+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var resp JustifyResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		_ = os.Remove(path)
		return nil, false
	}
	_ = os.Remove(path)
	return &resp, true
}

// WriteJustifyResponse per-user daemon tarafından çağrılır.
func WriteJustifyResponse(resp JustifyResponse) error {
	if !ensureJustifyDirs() {
		return fmt.Errorf("justify dizinleri hazır değil")
	}
	resp.Time = time.Now().UTC().Format(time.RFC3339)
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	dst := filepath.Join(JustifyRespDir, resp.ID+".json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o644)
	return os.Rename(tmp, dst)
}

// GCJustify süresi geçmiş istek/yanıt dosyalarını temizler.
func GCJustify() {
	cutoff := time.Now().Add(-justifyMaxAge)
	for _, dir := range []string{JustifyReqDir, JustifyRespDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			if info.ModTime().Before(cutoff) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}
