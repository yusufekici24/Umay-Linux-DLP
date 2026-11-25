package quarantine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// O6: eski ModTime'lı yeni karantina dosyası silinmemeli, gerçekten süresi
// dolan (manifest + ModTime eski) silinmeli.
func TestRunGCRetentionFromQuarantineTime(t *testing.T) {
	old := Dir
	Dir = t.TempDir()
	defer func() { Dir = old }()

	oldTime := time.Now().Add(-400 * 24 * time.Hour)

	// 1) Eski dosya şimdi karantinaya alındı (Chtimes'ı atlayarak ModTime'ı eski simüle et).
	fresh := filepath.Join(Dir, "fresh")
	os.WriteFile(fresh, []byte("a"), 0o600)
	os.Chtimes(fresh, oldTime, oldTime)
	appendManifest(Record{Stored: "fresh", QuarantinedAt: time.Now().UTC()})

	// 2) Gerçekten süresi dolmuş.
	expired := filepath.Join(Dir, "expired")
	os.WriteFile(expired, []byte("b"), 0o600)
	os.Chtimes(expired, oldTime, oldTime)
	appendManifest(Record{Stored: "expired", QuarantinedAt: oldTime.UTC()})

	// 3) Manifest kaydı olmayan eski kayıt: ModTime'a geri dönüş (süresi dolmuş).
	legacy := filepath.Join(Dir, "legacy")
	os.WriteFile(legacy, []byte("c"), 0o600)
	os.Chtimes(legacy, oldTime, oldTime)

	runGC(60*24*time.Hour, 1)

	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("yeni karantina dosyası silindi: %v", err)
	}
	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Fatal("süresi dolan dosya silinmedi")
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("manifestsiz eski dosya ModTime ile silinmedi")
	}
}

func TestQuarantineResetsModTime(t *testing.T) {
	old := Dir
	Dir = t.TempDir()
	defer func() { Dir = old }()
	src := filepath.Join(t.TempDir(), "doc.txt")
	os.WriteFile(src, []byte("x"), 0o600)
	past := time.Now().Add(-500 * 24 * time.Hour)
	os.Chtimes(src, past, past)
	stored, err := Quarantine(src, Record{})
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(Dir, stored))
	if time.Since(fi.ModTime()) > time.Hour {
		t.Fatalf("ModTime şimdiye çekilmedi: %v", fi.ModTime())
	}
}
