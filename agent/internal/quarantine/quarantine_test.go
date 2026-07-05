package quarantine

import (
	"os"
	"path/filepath"
	"testing"
)

func setup(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	Dir = filepath.Join(tmp, "quarantine")
	return tmp
}

func TestQuarantineAndRestore(t *testing.T) {
	tmp := setup(t)
	orig := filepath.Join(tmp, "gizli.txt")
	if err := os.WriteFile(orig, []byte("12345678901 TCKN"), 0o644); err != nil {
		t.Fatal(err)
	}

	stored, err := Quarantine(orig, Record{RuleID: "r1", MatchTypes: "tckn"})
	if err != nil {
		t.Fatal(err)
	}
	// Orijinal taşınmış olmalı.
	if _, err := os.Stat(orig); !os.IsNotExist(err) {
		t.Fatal("orijinal dosya karantina sonrası kalmamalıydı")
	}
	// Karantina dosyası 0000 izinli olmalı (erişime kapalı).
	info, err := os.Stat(filepath.Join(Dir, stored))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0 {
		t.Fatalf("karantina dosyası 0000 olmalı, alınan %o", info.Mode().Perm())
	}
	// Manifest 1 kayıt içermeli.
	if recs, _ := List(); len(recs) != 1 || recs[0].Stored != stored {
		t.Fatalf("manifest 1 kayıt içermeliydi: %+v", recs)
	}

	// Geri al → orijinal yola dönmeli, izinler eski hâline gelmeli.
	if err := Restore(stored); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orig); err != nil {
		t.Fatalf("geri alma sonrası orijinal dosya olmalıydı: %v", err)
	}
	if recs, _ := List(); len(recs) != 0 {
		t.Fatalf("geri alma sonrası manifest boş olmalı: %+v", recs)
	}
}

func TestQuarantineAndDelete(t *testing.T) {
	tmp := setup(t)
	orig := filepath.Join(tmp, "data.bin")
	os.WriteFile(orig, []byte("secret"), 0o600)

	stored, err := Quarantine(orig, Record{})
	if err != nil {
		t.Fatal(err)
	}
	if err := Delete(stored); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(Dir, stored)); !os.IsNotExist(err) {
		t.Fatal("silinen karantina dosyası kalmamalıydı")
	}
	if recs, _ := List(); len(recs) != 0 {
		t.Fatalf("silme sonrası manifest boş olmalı: %+v", recs)
	}
}

func TestDeleteRejectsPathTraversal(t *testing.T) {
	setup(t)
	if err := Delete("../../etc/passwd"); err == nil {
		t.Fatal("path traversal reddedilmeliydi")
	}
}
