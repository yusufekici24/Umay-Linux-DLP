package notify

import (
	"mime"
	"strings"
	"testing"

	"github.com/linuxdlp/server/internal/db/models"
)

func TestHeaderInjection(t *testing.T) {
	for _, subj := range []string{
		"host\r\nBcc: x@y",
		"host\nBcc: x@y",
		"host\rBcc: x@y",
		"a\x00b\x1b[0m Bcc: x@y",
		strings.Repeat("Ü", 5000),
	} {
		msg := buildMIMEMessage("dlp@x.y\r\nCc: z@z", []string{"a@b.c"}, subj, "gövde")
		head := strings.SplitN(msg, "\r\n\r\n", 2)[0]
		lines := strings.Split(head, "\r\n")
		if len(lines) != 5 {
			t.Fatalf("başlık satırı sayısı %d (enjeksiyon?): %q", len(lines), head)
		}
		for _, l := range lines {
			if strings.HasPrefix(l, "Bcc:") || strings.HasPrefix(l, "Cc:") {
				t.Fatalf("enjekte başlık: %q", l)
			}
		}
		dec, err := new(mime.WordDecoder).DecodeHeader(strings.TrimPrefix(lines[2], "Subject: "))
		if err != nil || len([]rune(dec)) > maxHeaderLen {
			t.Fatalf("konu çözülemedi/uzun: %v %d", err, len(dec))
		}
	}
	if got := encodeSubject("[LinuxDLP] Dosya Aktarımı"); !strings.Contains(got, "=?utf-8?q?") {
		t.Fatalf("RFC 2047 kodlaması yok: %q", got)
	}
}

func TestParseRecipients(t *testing.T) {
	if got, err := parseRecipients([]string{"Ali <a@b.c>", " d@e.f "}); err != nil || got[0] != "a@b.c" || got[1] != "d@e.f" {
		t.Fatalf("beklenmeyen: %v %v", got, err)
	}
	for _, bad := range []string{"a@b.c\r\nBcc: x@y.z", "yok", "a@b.c, d@e.f"} {
		if _, err := parseRecipients([]string{bad}); err == nil {
			t.Fatalf("geçersiz adres kabul edildi: %q", bad)
		}
	}
}

func TestSyslogMsgSingleLine(t *testing.T) {
	m := syslogAlertMsg(models.Alert{Severity: "critical"}, models.Event{AgentID: "a\r\n<34>1 forged", Type: "x\ny"})
	if strings.ContainsAny(m, "\r\n") {
		t.Fatalf("satır sonu kaldı: %q", m)
	}
}
