package policy

import (
	"path/filepath"
	"testing"
)

func TestFeatureFlags_PersistAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "features.json")

	// 1. örnek: command_auditing kapatılır → diske yazılır.
	ff := DefaultFeatureFlags()
	ff.SetPersistPath(path)
	if !ff.CommandAuditing() {
		t.Fatal("varsayılan açık olmalı")
	}
	if err := ff.Update([]byte(`{"command_auditing":false}`)); err != nil {
		t.Fatal(err)
	}
	if ff.CommandAuditing() {
		t.Fatal("güncelleme sonrası kapalı olmalı")
	}

	// 2. örnek (yeniden başlatma): yeni nesne aynı dosyayı yükler → son bilinen
	// ayar (kapalı) geçerli olmalı; sunucuya ulaşılmasa bile.
	ff2 := DefaultFeatureFlags()
	ff2.SetPersistPath(path)
	if ff2.CommandAuditing() {
		t.Fatal("restart sonrası son bilinen ayar (kapalı) korunmalıydı")
	}
	// Diğer bayraklar (açık) korunmalı.
	if !ff2.USBMonitoring() {
		t.Fatal("diğer bayraklar açık kalmalı")
	}
}
