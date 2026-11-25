package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestEncodeDecode_RoundTrip(t *testing.T) {
	pub, priv := testKeyPair(t)
	lic := &License{
		LicenseID: "LIC-001",
		Customer:  "Örnek A.Ş.",
		IssuedAt:  time.Now().UTC().Truncate(time.Second),
		ExpiresAt: time.Now().UTC().Add(365 * 24 * time.Hour).Truncate(time.Second),
		MaxAgents: 100,
		Modules:   []string{"dlp", "ocr"},
	}
	raw, err := Encode(priv, lic)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got.Customer != lic.Customer || got.MaxAgents != 100 || got.LicenseID != "LIC-001" {
		t.Fatalf("roundtrip alan kaybı: %+v", got)
	}
}

func TestDecode_RejectsTamperedPayload(t *testing.T) {
	pub, priv := testKeyPair(t)
	lic := &License{
		LicenseID: "LIC-002", Customer: "X", IssuedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour), MaxAgents: 5,
	}
	raw, err := Encode(priv, lic)
	if err != nil {
		t.Fatal(err)
	}
	// max_agents alanını şişirmeye çalışan saldırgan: imzayı koruyup payload'ı değiştirir.
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	forged := strings.Replace(string(payload), `"max_agents":5`, `"max_agents":9999`, 1)
	if forged == string(payload) {
		t.Fatal("test payload'ı değiştirilemedi")
	}
	env.Payload = base64.StdEncoding.EncodeToString([]byte(forged))
	tampered, _ := json.Marshal(env)
	if _, err := Decode(tampered, pub); err == nil {
		t.Fatal("kurcalanmış lisans kabul edildi")
	}
}

func TestDecode_RejectsWrongKey(t *testing.T) {
	_, priv := testKeyPair(t)
	otherPub, _ := testKeyPair(t)
	lic := &License{
		LicenseID: "LIC-003", Customer: "X", IssuedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour), MaxAgents: 5,
	}
	raw, err := Encode(priv, lic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(raw, otherPub); err == nil {
		t.Fatal("yanlış anahtarla imzalanmış lisans kabul edildi")
	}
}

func TestManager_DemoModeWithoutFile(t *testing.T) {
	m := NewManager(filepath.Join(t.TempDir(), "yok.lic"))
	st := m.StatusNow(time.Now())
	if st.Status != "demo" || st.MaxAgents != DemoMaxAgents {
		t.Fatalf("beklenen demo mod, alınan: %+v", st)
	}
	if err := m.EnrollCheck(DemoMaxAgents-1, time.Now()); err != nil {
		t.Fatalf("demo limiti altında kayıt reddedildi: %v", err)
	}
	if err := m.EnrollCheck(DemoMaxAgents, time.Now()); err == nil {
		t.Fatal("demo limiti aşımına izin verildi")
	}
}

func TestManager_EnrollCheckExpired(t *testing.T) {
	m := &Manager{}
	m.lic = &License{
		Customer: "X", MaxAgents: 10,
		ExpiresAt: time.Now().Add(-time.Hour),
	}
	if err := m.EnrollCheck(1, time.Now()); err == nil {
		t.Fatal("süresi dolmuş lisansla kayda izin verildi")
	}
	st := m.StatusNow(time.Now())
	if st.Status != "expired" {
		t.Fatalf("beklenen expired, alınan: %s", st.Status)
	}
}

func TestManager_EnrollCheckLimit(t *testing.T) {
	m := &Manager{}
	m.lic = &License{
		Customer: "X", MaxAgents: 10,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := m.EnrollCheck(9, time.Now()); err != nil {
		t.Fatalf("limit altında kayıt reddedildi: %v", err)
	}
	if err := m.EnrollCheck(10, time.Now()); err == nil {
		t.Fatal("limit aşımına izin verildi")
	}
}

func TestManager_ReloadValidFile(t *testing.T) {
	// Gömülü placeholder key ile Reload demo moda düşmeli; bu test gömülü
	// anahtar gerçek anahtarla değiştirildiğinde de anlamlı kalır: geçersiz
	// (başka anahtarla imzalı) dosya her durumda reddedilir.
	_, priv := testKeyPair(t)
	lic := &License{
		LicenseID: "LIC-004", Customer: "X", IssuedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour), MaxAgents: 5,
	}
	raw, err := Encode(priv, lic)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.lic")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(path)
	if m.Current() != nil {
		t.Fatal("gömülü anahtarla doğrulanamayacak lisans kabul edildi")
	}
	if st := m.StatusNow(time.Now()); st.Status != "demo" {
		t.Fatalf("beklenen demo, alınan: %s", st.Status)
	}
}
