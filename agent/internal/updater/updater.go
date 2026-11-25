// Package updater, root yetkili dar güncelleme yardımcısının (dlp-agent-updater)
// mantığıdır (O11). Ajan ProtectSystem=strict nedeniyle /usr/bin'e yazamaz; bu
// yüzden doğrulanmış binary'yi güncelleme dizinine bırakıp bir istek dosyası
// yazar. Yardımcı (systemd path unit ile tetiklenir) AJANA GÜVENMEDEN imzayı ve
// sürümü yeniden doğrular, binary'yi kendi kopyasında yeniden özetler, yedekler,
// atomik rename ile yerleştirir, ajanı yeniden başlatır ve sağlık kontrolü
// başarısızsa yedeğe döner.
package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/linuxdlp/agent/internal/version"
)

const (
	RequestName = "request.json"
	ResultName  = "result.json"
	StagedName  = "staged/dlp-agent.new" // güncelleme dizinine göre; istek yolu belirleyemez

	MaxBinarySize  int64 = 256 << 20
	maxRequestSize int64 = 64 << 10
)

// Request ajanın yazdığı istek. Alanların hepsi YENİDEN doğrulanır.
type Request struct {
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
	CommandID string `json:"command_id,omitempty"`
}

// Result yardımcının sonucu; yeniden başlayan ajan okuyup sunucuya raporlar.
type Result struct {
	Success bool      `json:"success"`
	Version string    `json:"version"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

// Config bağımlılıkları enjekte edilebilir kılar (testlerde sahte).
type Config struct {
	Dir        string // güncelleme dizini (…/dlp-agent/update)
	BinaryPath string // /usr/bin/dlp-agent

	Verify         func(version, sha256hex, sig string) error // updatesig.Verify
	CurrentVersion func() (string, error)                     // çalışan ajanın sürümü
	Restart        func() error
	Health         func() error // tek deneme; nil → sağlıklı
	HealthTimeout  time.Duration
	HealthInterval time.Duration
	Sleep          func(time.Duration)
	Now            func() time.Time
}

// Run isteği işler. İstek dosyası okunur okunmaz silinir (tekrar tetiklenme
// döngüsü olmasın); sonuç result.json'a yazılır.
func Run(c Config) (err error) {
	if c.Sleep == nil {
		c.Sleep = time.Sleep
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.HealthInterval == 0 {
		c.HealthInterval = 2 * time.Second
	}
	if c.HealthTimeout == 0 {
		c.HealthTimeout = 60 * time.Second
	}

	req, rerr := readRequest(c.Dir)
	if rerr != nil {
		return c.finish(Request{}, rerr)
	}
	defer os.Remove(filepath.Join(c.Dir, StagedName))
	return c.finish(req, c.apply(req))
}

func (c Config) finish(req Request, err error) error {
	res := Result{Success: err == nil, Version: req.Version, At: c.Now().UTC(), Message: "güncelleme uygulandı"}
	if err != nil {
		res.Message = err.Error()
	}
	b, _ := json.Marshal(res)
	writeNoFollow(filepath.Join(c.Dir, ResultName), b)
	return err
}

func writeNoFollow(path string, b []byte) {
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return
	}
	_, _ = f.Write(b)
	_ = f.Close()
}

func readRequest(dir string) (Request, error) {
	var req Request
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return req, errors.New("güncelleme dizini geçersiz (sembolik bağ olabilir)")
	}
	p := filepath.Join(dir, RequestName)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return req, fmt.Errorf("istek okunamadı: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRequestSize))
	f.Close()
	_ = os.Remove(p)
	if err != nil {
		return req, err
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, fmt.Errorf("istek ayrıştırılamadı: %w", err)
	}
	req.SHA256 = strings.ToLower(strings.TrimSpace(req.SHA256))
	return req, nil
}

func (c Config) apply(req Request) error {
	if req.Version == "" || req.SHA256 == "" || req.Signature == "" {
		return errors.New("istek eksik (version/sha256/signature)")
	}
	// 1) İmza: gömülü release anahtarı; ajan ele geçirilmiş olsa bile geçersiz.
	if err := c.Verify(req.Version, req.SHA256, req.Signature); err != nil {
		return fmt.Errorf("imza doğrulama başarısız: %w", err)
	}
	// 2) Sürüm düşürme engeli: yalnızca kesin olarak daha yeni sürüm (allow_downgrade yok).
	cur, err := c.CurrentVersion()
	if err != nil {
		return fmt.Errorf("mevcut sürüm okunamadı: %w", err)
	}
	if !version.Newer(req.Version, cur) {
		return fmt.Errorf("sürüm reddedildi: hedef %s mevcut %s sürümünden yeni değil", req.Version, cur)
	}

	// 3) Binary: kendi kopyamıza akıtırken özetle (TOCTOU yok: doğrulanan bayt = yazılan bayt).
	newPath := filepath.Join(filepath.Dir(c.BinaryPath), ".dlp-agent.new")
	if err := copyHashed(filepath.Join(c.Dir, StagedName), newPath, req.SHA256); err != nil {
		os.Remove(newPath)
		return err
	}

	// 4) Yedek (sabit bağ) + atomik yerleştirme.
	backup := c.BinaryPath + ".bak"
	_ = os.Remove(backup)
	if err := os.Link(c.BinaryPath, backup); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("yedekleme başarısız: %w", err)
	}
	if err := os.Rename(newPath, c.BinaryPath); err != nil {
		os.Remove(newPath)
		return fmt.Errorf("binary yerleştirilemedi: %w", err)
	}

	// 5) Yeniden başlat + sağlık; başarısızsa geri al.
	herr := c.Restart()
	if herr == nil {
		herr = c.waitHealthy()
	}
	if herr != nil {
		if rerr := os.Rename(backup, c.BinaryPath); rerr != nil {
			return fmt.Errorf("sağlık kontrolü başarısız (%v) VE geri alma başarısız: %w", herr, rerr)
		}
		_ = c.Restart()
		return fmt.Errorf("sağlık kontrolü başarısız, önceki sürüme dönüldü: %w", herr)
	}
	return nil
}

func (c Config) waitHealthy() error {
	if c.Health == nil {
		return nil
	}
	deadline := c.Now().Add(c.HealthTimeout)
	var last error
	for {
		if last = c.Health(); last == nil {
			return nil
		}
		if !c.Now().Before(deadline) {
			return fmt.Errorf("%s içinde sağlıklı olmadı: %w", c.HealthTimeout, last)
		}
		c.Sleep(c.HealthInterval)
	}
}

func copyHashed(src, dst, wantSHA string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("hazırlanan binary açılamadı: %w", err)
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.New("hazırlanan binary düzgün bir dosya değil")
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o755)
	if err != nil {
		return fmt.Errorf("geçici dosya oluşturulamadı: %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, MaxBinarySize+1))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("kopyalama hatası: %w", err)
	}
	if n > MaxBinarySize {
		return errors.New("binary boyut sınırını aşıyor")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSHA {
		return fmt.Errorf("SHA-256 uyuşmazlığı: beklenen=%s alınan=%s", wantSHA, got)
	}
	return os.Chmod(dst, 0o755)
}
