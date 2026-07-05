package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAudit_VerifyCleanChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Info("agent başlatıldı", map[string]string{"version": "1.2.3"})
	l.Warn("komut reddedildi", map[string]string{"reason": "replay", "id": "abc"})
	l.Critical("politika ihlali", map[string]string{"path": "/home/u/gizli.pdf"})
	l.Close()

	invalid, err := Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(invalid) != 0 {
		t.Fatalf("temiz zincir geçerli olmalıydı, geçersiz: %v", invalid)
	}
}

// Details'in hash'e dahil edilmesi sayesinde, yalnızca detay alanını değiştiren
// bir kurcalama da artık tespit edilmeli (eski sürümde fark edilmiyordu).
func TestAudit_DetailsTamperDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, _ := New(path)
	l.Info("dosya bloklandı", map[string]string{"path": "/home/u/gizli.pdf"})
	l.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Detay değerini sessizce değiştir (hash'i güncellemeden).
	tampered := []byte(string(data))
	out := []byte(replaceFirst(string(tampered), "gizli.pdf", "zarar.txt"))
	if string(out) == string(data) {
		t.Fatal("test kurulumu: değiştirilecek metin bulunamadı")
	}
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatal(err)
	}

	invalid, err := Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(invalid) == 0 {
		t.Fatal("detay kurcalaması tespit edilmeliydi")
	}
}

func TestAudit_HeadAdvances(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, _ := New(path)
	defer l.Close()

	if seq, h := l.Head(); seq != 0 || h != "" {
		t.Fatalf("başlangıçta head boş olmalı, alınan seq=%d hash=%q", seq, h)
	}
	l.Info("olay-1", nil)
	l.Info("olay-2", nil)
	seq, h := l.Head()
	if seq != 2 || h == "" {
		t.Fatalf("head ilerlememeli olmalıydı: seq=%d hash=%q", seq, h)
	}
}

// Yeniden başlatma zinciri sürdürmeli: ikinci New() seq ve prev_hash'i geri
// yüklemeli, böylece tek dosya tek geçerli zincir olarak kalır (Verify temiz)
// ve Head() restart'ta seq'i geriye DÜŞÜRMEMELİDİR (anchoring için kritik).
func TestAudit_ChainSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")

	l1, _ := New(path)
	l1.Info("olay-1", map[string]string{"a": "1"})
	l1.Info("olay-2", map[string]string{"a": "2"})
	seq1, hash1 := l1.Head()
	l1.Close()

	// "Yeniden başlatma": aynı dosyayı tekrar aç.
	l2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	seq2, hash2 := l2.Head()
	if seq2 != seq1 || hash2 != hash1 {
		t.Fatalf("restart sonrası head korunmalıydı: önce seq=%d hash=%q, sonra seq=%d hash=%q",
			seq1, hash1, seq2, hash2)
	}
	l2.Info("olay-3", map[string]string{"a": "3"})
	if seq3, _ := l2.Head(); seq3 != 3 {
		t.Fatalf("restart sonrası seq devam etmeliydi: beklenen 3, alınan %d", seq3)
	}
	l2.Close()

	invalid, err := Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(invalid) != 0 {
		t.Fatalf("restart sınırını aşan zincir temiz olmalıydı, geçersiz: %v", invalid)
	}
}

func replaceFirst(s, old, new string) string {
	idx := indexOf(s, old)
	if idx < 0 {
		return s
	}
	return s[:idx] + new + s[idx+len(old):]
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
