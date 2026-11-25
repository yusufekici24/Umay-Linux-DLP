package monitor

import (
	"strings"
	"testing"

	"github.com/linuxdlp/agent/pkg/apitypes"
)

func TestNotifyBody_TCKNFile(t *testing.T) {
	rule := &apitypes.PolicyRule{ID: "6c22aaa8"}
	details := map[string]string{
		"match_types": "tckn",
		"path":        "/home/kullanici/Masaüstü/dlptest.docx",
	}
	body := notifyBody(apitypes.ActionNotify, rule, details)

	for _, want := range []string{
		"Yasaklı içerik tespit edildi: T.C. Kimlik Numarası",
		"Dosya: /home/kullanici/Masaüstü/dlptest.docx",
		"Uygulanan işlem: İşlem kayıt altına alındı ve yöneticiye bildirildi.",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("gövde %q içermeliydi, alınan:\n%s", want, body)
		}
	}
	// Ham UUID kullanıcıya gösterilmemeli.
	if strings.Contains(body, "6c22aaa8") {
		t.Fatalf("gövde ham kural ID'si içermemeli:\n%s", body)
	}
}

func TestNotifyBody_MultiTypeBlock(t *testing.T) {
	rule := &apitypes.PolicyRule{ID: "x"}
	details := map[string]string{"match_types": "iban_tr,credit_card"}
	body := notifyBody(apitypes.ActionBlock, rule, details)

	if !strings.Contains(body, "IBAN") || !strings.Contains(body, "Kredi Kartı Numarası") {
		t.Fatalf("birden çok tür listelenmeliydi:\n%s", body)
	}
	// Dosya dışı kanalda block engelleme değildir; metin karantina/engelleme iddia etmemeli.
	if strings.Contains(body, "karantina") || strings.Contains(body, "engellendi") {
		t.Fatalf("dosya dışı block karantina/engelleme iddia etmemeli:\n%s", body)
	}
	details["path"] = "/media/usb/x.csv"
	if body := notifyBody(apitypes.ActionBlock, rule, details); !strings.Contains(body, "Dosya karantinaya alındı") {
		t.Fatalf("dosya kanalında block karantina olarak gösterilmeliydi:\n%s", body)
	}
}

func TestHumanMatchTypes_Unknown(t *testing.T) {
	if got := humanMatchTypes("tckn,bilinmeyen"); !strings.Contains(got, "T.C. Kimlik Numarası") || !strings.Contains(got, "bilinmeyen") {
		t.Fatalf("bilinen çevrilmeli, bilinmeyen olduğu gibi kalmalı: %q", got)
	}
}
