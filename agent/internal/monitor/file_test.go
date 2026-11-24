package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIsMediaPath(t *testing.T) {
	cases := map[string]bool{
		"/media":                           true,
		"/media/user/USB":                  true,
		"/run/media":                       true,
		"/run/media/ekici/KINGSTON/x.docx": true,
		"/mnt":                             true,
		"/mnt/backup/report.pdf":           true,
		"/run":                             false,
		"/run/user/1000/foo":               false,
		"/mntx/data":                       false,
		"/home/ekici/media/notreal":        false,
	}
	for path, want := range cases {
		if got := isMediaPath(path); got != want {
			t.Errorf("isMediaPath(%q) = %v, beklenen %v", path, got, want)
		}
	}
}

func TestIsExcluded_MediaOverridesBroadExcludes(t *testing.T) {
	// Kullanıcı yapılandırması /run'ı hariç tutsa bile /run/media izlenmeli:
	// USB izleme DLP'nin çekirdek işlevidir.
	m := &FileMonitor{excludePaths: []string{"/proc", "/sys", "/dev", "/run"}}

	watchable := []string{
		"/run/media/ekici/USB/gizli.docx",
		"/media/user/DISK/rapor.pdf",
		"/mnt/backup/veri.csv",
	}
	for _, p := range watchable {
		if m.isExcluded(p) {
			t.Errorf("isExcluded(%q) = true, medya yolu izlenebilir olmalı", p)
		}
	}

	// /run altındaki medya-dışı yollar hariç tutulmaya devam etmeli.
	excluded := []string{
		"/run/user/1000/pulse/x",
		"/proc/1/status",
		"/sys/class/net",
	}
	for _, p := range excluded {
		if !m.isExcluded(p) {
			t.Errorf("isExcluded(%q) = false, hariç tutulmalı", p)
		}
	}
}

func TestIsExcluded_TempAndNoiseOnMedia(t *testing.T) {
	// Yalnızca kullanıcı adı taşıyan kilit dosyaları medyada da atlanır;
	// uzantı bazlı hiçbir şey (.swp, .bak ...) medyada atlanmaz.
	m := &FileMonitor{}
	noise := []string{
		"/run/media/ekici/USB/.~lock.rapor.odt#",
		"/mnt/x/~$rapor.docx",
	}
	for _, p := range noise {
		if !m.isExcluded(p) {
			t.Errorf("isExcluded(%q) = false, kilit dosyası hariç tutulmalı", p)
		}
	}
	scanned := []string{
		"/media/user/DISK/belge.swp", "/media/user/DISK/x.csv.bak", "/run/media/u/USB/a.old",
		"/mnt/x/a.tmp", "/media/u/D/a.cache", "/media/u/D/a.part", "/media/u/D/tckn.csv~",
	}
	for _, p := range scanned {
		if m.isExcluded(p) {
			t.Errorf("isExcluded(%q) = true, medyada taranmalı", p)
		}
	}
}

func TestIsExcluded_Table(t *testing.T) {
	proj := t.TempDir()
	os.WriteFile(filepath.Join(proj, "go.mod"), nil, 0o600)
	plain := t.TempDir()
	m := &FileMonitor{}
	cases := []struct {
		path string
		want bool
	}{
		{"/home/u/Belgeler/x.csv.bak", false},
		{"/home/u/Belgeler/x.old", false},
		{"/home/u/Belgeler/x.tmp", false},
		{"/home/u/x.swp", true},
		{"/home/u/Downloads/a.crdownload", true},
		{"/home/u/Downloads/a.csv", false},
		{"/home/u/snap/firefox/common/Downloads/x.csv", false},
		{"/home/u/snap/firefox/common/.cache/x", true},
		{"/snap/firefox/123/x", true},
		{"/home/u/.var/app/org.mozilla.firefox/Downloads/a.pdf", false},
		{"/home/u/.var/app/org.mozilla.firefox/config/a", true},
		{"/home/u/.var/app/org.mozilla.firefox/.cache/a", true},
		{"/home/u/Belgeler/run/veri.csv", false},
		{"/run/user/1000/x", true},
		{"/run", true},
		{"/var/cache/apt/x", true},
		{"/home/u/proj/node_modules/x.js", true},
		{filepath.Join(proj, "build", "out.bin"), true},
		{filepath.Join(plain, "build", "rapor.csv"), false},
	}
	for _, c := range cases {
		if got := m.isExcluded(c.path); got != c.want {
			t.Errorf("isExcluded(%q) = %v, beklenen %v", c.path, got, c.want)
		}
	}
}

func TestShouldDebounce_RescansChangedContent(t *testing.T) {
	m := &FileMonitor{recentSeen: map[string]seenFile{}}
	p := filepath.Join(t.TempDir(), "a.csv")
	os.WriteFile(p, []byte("aaaa"), 0o600)
	if m.shouldDebounce(p) {
		t.Fatal("ilk yazma debounce edilmemeli")
	}
	if !m.shouldDebounce(p) {
		t.Fatal("aynı sürüm pencere içinde tekrar taranmamalı")
	}
	os.WriteFile(p, []byte("bbbbbbbb"), 0o600) // boyut değişti
	if m.shouldDebounce(p) {
		t.Fatal("içerik değişti, yeniden taranmalı")
	}
	// Aynı boyut, farklı mtime
	os.WriteFile(p, []byte("cccccccc"), 0o600)
	os.Chtimes(p, time.Now(), time.Now().Add(-time.Hour))
	if m.shouldDebounce(p) {
		t.Fatal("mtime değişti, yeniden taranmalı")
	}
}
