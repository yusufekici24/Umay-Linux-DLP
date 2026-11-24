package monitor

import "testing"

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
	// Geçici/kilit dosyaları çıkarılabilir ortamda da atlanmalı.
	m := &FileMonitor{}
	noise := []string{
		"/run/media/ekici/USB/.~lock.rapor.odt#",
		"/media/user/DISK/belge.swp",
		"/mnt/x/~$rapor.docx",
	}
	for _, p := range noise {
		if !m.isExcluded(p) {
			t.Errorf("isExcluded(%q) = false, gürültü dosyası hariç tutulmalı", p)
		}
	}
}
