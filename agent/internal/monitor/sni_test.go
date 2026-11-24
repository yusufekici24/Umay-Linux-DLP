package monitor

import (
	"encoding/binary"
	"testing"
)

// buildClientHello test için minimal ama yapısal olarak doğru TLS ClientHello üretir.
func buildClientHello(serverName string) []byte {
	name := []byte(serverName)

	// server_name uzantısı
	sni := make([]byte, 0, 16+len(name))
	sni = append(sni, 0, 0) // ext type = 0
	extData := make([]byte, 0, 8+len(name))
	// server_name_list: len(2) + type(1) + name_len(2) + name
	listLen := 3 + len(name)
	extData = append(extData, byte(listLen>>8), byte(listLen))
	extData = append(extData, 0) // host_name
	extData = append(extData, byte(len(name)>>8), byte(len(name)))
	extData = append(extData, name...)
	sni = append(sni, byte(len(extData)>>8), byte(len(extData)))
	sni = append(sni, extData...)

	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03)          // client_version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session_id len
	body = append(body, 0, 2, 0x13, 0x01)    // cipher_suites: 1 adet
	body = append(body, 1, 0)                // compression: null
	body = append(body, byte(len(sni)>>8), byte(len(sni)))
	body = append(body, sni...)

	hs := make([]byte, 0, len(body)+4)
	hs = append(hs, 0x01, 0, 0, 0) // ClientHello, len(3)
	binary.BigEndian.PutUint32(hs[0:], uint32(len(body))|0x01000000)
	hs = append(hs[:4], body...)

	rec := []byte{0x16, 0x03, 0x01, 0, 0}
	binary.BigEndian.PutUint16(rec[3:], uint16(len(hs)))
	return append(rec, hs...)
}

func TestParseSNI(t *testing.T) {
	if got := parseSNI(buildClientHello("drive.google.com")); got != "drive.google.com" {
		t.Fatalf("SNI çıkarılamadı: %q", got)
	}
	if got := parseSNI([]byte{0x17, 0x03, 0x03, 0, 5, 1, 2, 3, 4, 5}); got != "" {
		t.Fatalf("uygulama verisi SNI üretmemeli: %q", got)
	}
	if got := parseSNI(nil); got != "" {
		t.Fatalf("boş girdi SNI üretmemeli: %q", got)
	}
	// Kesik/bozuk paket panic'lememeli.
	ch := buildClientHello("example.com")
	for i := 0; i < len(ch); i += 7 {
		_ = parseSNI(ch[:i])
	}
}

func TestClassifyDomain(t *testing.T) {
	cases := map[string]string{
		"drive.google.com":                "cloud_storage",
		"www.dropbox.com":                 "cloud_storage",
		"content.dropboxapi.com":          "cloud_storage",
		"wetransfer.com":                  "file_transfer",
		"chatgpt.com":                     "generative_ai",
		"claude.ai":                       "generative_ai",
		"gist.github.com":                 "code_hosting",
		"cdn.pastebin.com":                "paste_site",
		"intranet.example.local":          "",
		"tenant.sharepoint.com":           "cloud_storage",
		"myaccount.blob.core.windows.net": "cloud_storage",
	}
	for domain, want := range cases {
		if got := classifyDomain(domain); got != want {
			t.Errorf("classifyDomain(%q) = %q, beklenen %q", domain, got, want)
		}
	}
}
