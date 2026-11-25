// Package quarantine, blok modunda yakalanan hassas dosyaların güvenli bir
// alana taşınmasını, kayıt defterinin (manifest) tutulmasını, otomatik
// temizlenmesini (retention) ve panel komutuyla geri alınıp silinmesini sağlar.
//
// Karantina dizini 0700 + sahibi dlp-agent olduğundan normal kullanıcı içeriği
// göremez/geri alamaz. Yalnızca sunucu panelinden yetkili işlem yapılabilir.
package quarantine

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
)

// Dir karantinaya alınan dosyaların saklandığı dizin. Üretimde sabittir;
// test için override edilebilir olduğundan değişkendir.
var Dir = "/var/lib/dlp-agent/quarantine"

// manifestName karantina kayıt defteri (JSONL). GC/listeleme bu dosyayı atlar.
const manifestName = ".manifest.jsonl"

var mu sync.Mutex // manifest + dosya işlemlerini serileştirir

// Record karantinaya alınan tek bir dosyanın kaydıdır.
type Record struct {
	QuarantinedAt time.Time `json:"quarantined_at"`
	OriginalPath  string    `json:"original_path"`
	Stored        string    `json:"stored"`
	Size          int64     `json:"size"`
	RuleID        string    `json:"rule_id,omitempty"`
	MatchTypes    string    `json:"match_types,omitempty"`
	User          string    `json:"user,omitempty"`
	// Orijinal sahip/izin: geri almada (restore) eski hâline döndürmek için.
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
	Mode uint32 `json:"mode"`
}

func manifestPath() string { return filepath.Join(Dir, manifestName) }

// Quarantine srcPath'i karantinaya taşır, manifest'e kaydeder ve saklanan adı
// (stored) döner. meta içindeki RuleID/MatchTypes/User çağıran tarafından
// doldurulur; sahip/izin/size burada srcPath'ten okunur.
func Quarantine(srcPath string, meta Record) (string, error) {
	mu.Lock()
	defer mu.Unlock()

	if err := os.MkdirAll(Dir, 0o700); err != nil {
		return "", fmt.Errorf("karantina dizini oluşturulamadı: %w", err)
	}

	info, err := os.Stat(srcPath)
	if err != nil {
		return "", err
	}
	meta.Size = info.Size()
	meta.Mode = uint32(info.Mode().Perm())
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		meta.UID = st.Uid
		meta.GID = st.Gid
	}

	stored := fmt.Sprintf("%d_%s", time.Now().UnixNano(), filepath.Base(srcPath))
	dest := filepath.Join(Dir, stored)

	if err := moveFile(srcPath, dest); err != nil {
		return "", err
	}
	// Orijinal ModTime korunmuş olabilir; GC saklama süresi karantina anından sayılsın.
	now := time.Now()
	_ = os.Chtimes(dest, now, now)
	_ = os.Chmod(dest, 0o000) // içeriği erişime kapat (kanıt olarak durur)

	meta.QuarantinedAt = time.Now().UTC()
	meta.OriginalPath = srcPath
	meta.Stored = stored
	appendManifest(meta)

	return stored, nil
}

// Restore stored dosyayı orijinal yoluna geri taşır ve eski sahip/izinlerini
// geri yükler. Manifest kaydı düşülür.
func Restore(stored string) error {
	mu.Lock()
	defer mu.Unlock()

	rec, ok := findRecord(stored)
	if !ok {
		return fmt.Errorf("karantina kaydı bulunamadı: %s", stored)
	}
	src := filepath.Join(Dir, stored)
	if err := os.MkdirAll(filepath.Dir(rec.OriginalPath), 0o755); err != nil {
		return fmt.Errorf("hedef dizin oluşturulamadı: %w", err)
	}
	if err := moveFile(src, rec.OriginalPath); err != nil {
		return fmt.Errorf("geri taşıma başarısız: %w", err)
	}
	// Eski sahip ve izinleri geri yükle.
	if rec.Mode != 0 {
		_ = os.Chmod(rec.OriginalPath, os.FileMode(rec.Mode))
	} else {
		_ = os.Chmod(rec.OriginalPath, 0o600)
	}
	_ = os.Chown(rec.OriginalPath, int(rec.UID), int(rec.GID))

	removeRecord(stored)
	log.Warn().Str("stored", stored).Str("path", rec.OriginalPath).
		Msg("karantinadan geri alındı (panel komutu)")
	return nil
}

// Delete stored dosyayı kalıcı olarak siler ve manifest kaydını düşürür.
func Delete(stored string) error {
	mu.Lock()
	defer mu.Unlock()

	// Yol güvenliği: stored yalnızca taban ad olmalı (path traversal'i engelle).
	if filepath.Base(stored) != stored || stored == "" {
		return fmt.Errorf("geçersiz stored adı: %q", stored)
	}
	path := filepath.Join(Dir, stored)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	removeRecord(stored)
	log.Warn().Str("stored", stored).Msg("karantina dosyası kalıcı silindi (panel komutu)")
	return nil
}

// List manifest kayıtlarını döner (en yeni en üstte değil; çağıran sıralar).
func List() ([]Record, error) {
	mu.Lock()
	defer mu.Unlock()
	return readManifest()
}

// StartGC karantina otomatik temizleme görevini başlatır: retention süresinden
// eski dosyalar ve manifest kayıtları silinir. Başlangıçta bir kez, sonra
// günde bir çalışır.
// warnBytes>0 ise toplam boyut bu eşiği aşınca uyarı loglanır (silme yapılmaz).
func StartGC(retentionDays int, warnBytes int64) {
	if retentionDays <= 0 {
		retentionDays = 60
	}
	retention := time.Duration(retentionDays) * 24 * time.Hour
	go func() {
		runGC(retention, warnBytes)
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for range t.C {
			runGC(retention, warnBytes)
		}
	}()
	log.Info().Int("retention_days", retentionDays).Msg("karantina otomatik temizleme görevi başlatıldı")
}

func runGC(retention time.Duration, warnBytes int64) {
	mu.Lock()
	defer mu.Unlock()

	entries, err := os.ReadDir(Dir)
	if err != nil {
		return // dizin henüz oluşmamış
	}
	cutoff := time.Now().Add(-retention)
	removed := 0
	var total int64
	recs, _ := readManifest()
	quarantinedAt := make(map[string]time.Time, len(recs))
	for _, r := range recs {
		quarantinedAt[r.Stored] = r.QuarantinedAt
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == manifestName {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		// Dosyalar 0000 izinli olsa da silme izni üst dizinden gelir (0700).
		// Saklama süresi karantina anından sayılır; eski kayıtlarda manifest yoksa
		// ModTime'a düşülür. İkisinden geç olanı alınır: delil asla erken silinmez.
		ref := info.ModTime()
		if t, ok := quarantinedAt[e.Name()]; ok && t.After(ref) {
			ref = t
		}
		if ref.Before(cutoff) {
			if os.Remove(filepath.Join(Dir, e.Name())) == nil {
				removed++
				continue
			}
		}
		total += info.Size()
	}
	if warnBytes > 0 && total > warnBytes {
		log.Warn().Int64("toplam_bayt", total).Int64("esik_bayt", warnBytes).
			Msg("karantina toplam boyutu uyarı eşiğini aştı (dosyalar silinmedi; disk alanını kontrol edin)")
	}
	pruneManifest(cutoff)
	if removed > 0 {
		log.Info().Int("silinen", removed).Dur("retention", retention).
			Msg("karantina otomatik temizliği: süresi dolan dosyalar silindi")
	}
}

func pruneManifest(cutoff time.Time) {
	recs, err := readManifest()
	if err != nil {
		return
	}
	var out []byte
	for _, r := range recs {
		if r.QuarantinedAt.After(cutoff) {
			line, _ := json.Marshal(r)
			out = append(out, line...)
			out = append(out, '\n')
		}
	}
	tmp := manifestPath() + ".tmp"
	if os.WriteFile(tmp, out, 0o600) == nil {
		_ = os.Rename(tmp, manifestPath())
	}
}

// --- iç yardımcılar (mu çağıran tarafından tutuluyor olmalı) ---

func appendManifest(rec Record) {
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	f, err := os.OpenFile(manifestPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Warn().Err(err).Msg("karantina manifest'ine yazılamadı")
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func readManifest() ([]Record, error) {
	data, err := os.ReadFile(manifestPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var recs []Record
	for _, line := range splitLines(data) {
		var r Record
		if json.Unmarshal(line, &r) == nil {
			recs = append(recs, r)
		}
	}
	return recs, nil
}

func findRecord(stored string) (Record, bool) {
	recs, _ := readManifest()
	for _, r := range recs {
		if r.Stored == stored {
			return r, true
		}
	}
	return Record{}, false
}

// removeRecord manifest'ten stored kaydını çıkarır (dosyayı yeniden yazar).
func removeRecord(stored string) {
	recs, err := readManifest()
	if err != nil {
		return
	}
	var out []byte
	for _, r := range recs {
		if r.Stored == stored {
			continue
		}
		line, _ := json.Marshal(r)
		out = append(out, line...)
		out = append(out, '\n')
	}
	tmp := manifestPath() + ".tmp"
	if os.WriteFile(tmp, out, 0o600) == nil {
		_ = os.Rename(tmp, manifestPath())
	}
}

// moveFile aynı fs'de rename, farklı fs'de kopyala+sil yapar. Silme başarısızsa
// (immutable/salt-okunur) içeriği sıfırlayıp erişimi kapatır.
func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyContents(src, dst); err != nil {
		return fmt.Errorf("kopyalama başarısız: %w", err)
	}
	if err := os.Remove(src); err != nil {
		truncated := os.Truncate(src, 0) == nil
		_ = os.Chmod(src, 0o000)
		if !truncated {
			return fmt.Errorf("orijinal silinemedi ve sıfırlanamadı: %w", err)
		}
		log.Warn().Str("path", src).Msg("orijinal silinemedi ancak içeriği sıfırlandı (truncate)")
	}
	return nil
}

func copyContents(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				lines = append(lines, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}
