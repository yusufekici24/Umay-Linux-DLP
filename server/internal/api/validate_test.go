package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	if _, ok := validName("  ", 128); ok {
		t.Error("yalnızca boşluktan oluşan ad geçersiz olmalı")
	}
	if _, ok := validName("", 128); ok {
		t.Error("boş ad geçersiz olmalı")
	}
	if _, ok := validName(strings.Repeat("a", 129), 128); ok {
		t.Error("128 rune sınırını aşan ad reddedilmeli")
	}
	got, ok := validName("  Finans Grubu  ", 128)
	if !ok || got != "Finans Grubu" {
		t.Errorf("validName kırpma: got=%q ok=%v", got, ok)
	}
	// Kontrol karakterleri (NUL, ESC, satır sonu) ayıklanmalı; yazdırılabilir
	// karakterler korunur.
	got, ok = validName("ad\x00\x1b\nsonu", 128)
	if !ok || got != "adsonu" {
		t.Errorf("kontrol karakteri ayıklama başarısız: got=%q ok=%v", got, ok)
	}
}

func TestValidOptionalText(t *testing.T) {
	if _, ok := validOptionalText("", 512); !ok {
		t.Error("boş açıklama geçerli olmalı")
	}
	if _, ok := validOptionalText(strings.Repeat("x", 513), 512); ok {
		t.Error("512 rune sınırını aşan açıklama reddedilmeli")
	}
	got, _ := validOptionalText("satır1\x00satır2", 512)
	if strings.ContainsRune(got, 0x00) {
		t.Errorf("NUL ayıklanmalı: %q", got)
	}
}

func TestValidJSONArray(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{"bos", "", false},
		{"gecerli-dizi", `[{"a":1},{"b":2}]`, true},
		{"bos-dizi", `[]`, true},
		{"nesne-dizi-degil", `{"a":1}`, false},
		{"bozuk-json", `[{`, false},
		{"skaler", `5`, false},
	}
	for _, c := range cases {
		got := validJSONArray(json.RawMessage(c.raw), 256*1024, 500)
		if got != c.want {
			t.Errorf("%s: validJSONArray(%q) = %v, beklenen %v", c.name, c.raw, got, c.want)
		}
	}

	// Eleman sayısı sınırı.
	big := "[" + strings.Repeat("0,", 501) + "0]"
	if validJSONArray(json.RawMessage(big), 256*1024, 500) {
		t.Error("500 öğe sınırını aşan dizi reddedilmeli")
	}

	// Bayt boyutu sınırı.
	if validJSONArray(json.RawMessage(`[0]`), 2, 500) {
		t.Error("bayt sınırını aşan dizi reddedilmeli")
	}
}
