package monitor

import (
	"encoding/binary"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"useradd":   "hesap",
		"sudo":      "yetki",
		"scp":       "sizdirma",
		"systemctl": "sistem",
		"mkfs.ext4": "sistem", // mkfs öneki
	}
	for cmd, want := range cases {
		got, ok := classify(cmd)
		if !ok || got != want {
			t.Errorf("classify(%q) = %q,%v; beklenen %q,true", cmd, got, ok, want)
		}
	}
	// İzlenmeyen komut.
	if _, ok := classify("ls"); ok {
		t.Error("ls izlenmemeli")
	}
}

func TestCommandBase(t *testing.T) {
	cases := map[string]string{
		"/usr/sbin/useradd -m yeniuser": "useradd",
		"sudo su -":                     "sudo",
		"curl https://x":                "curl",
		"dd":                            "dd",
	}
	for cmdline, want := range cases {
		if got := commandBase(cmdline); got != want {
			t.Errorf("commandBase(%q) = %q; beklenen %q", cmdline, got, want)
		}
	}
}

func TestParseExecTgid(t *testing.T) {
	// 44 baytlık sentetik cn_msg+proc_event: exec olayı, tgid=12345.
	buf := make([]byte, 44)
	binary.LittleEndian.PutUint32(buf[20:24], procEventExec)
	binary.LittleEndian.PutUint32(buf[40:44], 12345)
	if tgid, ok := parseExecTgid(buf); !ok || tgid != 12345 {
		t.Fatalf("parseExecTgid = %d,%v; beklenen 12345,true", tgid, ok)
	}

	// EXEC olmayan olay (örn. fork) → atlanmalı.
	other := make([]byte, 44)
	binary.LittleEndian.PutUint32(other[20:24], 0x00000001) // PROC_EVENT_FORK
	if _, ok := parseExecTgid(other); ok {
		t.Fatal("EXEC olmayan olay atlanmalıydı")
	}

	// Kısa tampon → atlanmalı.
	if _, ok := parseExecTgid(make([]byte, 30)); ok {
		t.Fatal("kısa tampon reddedilmeliydi")
	}
}
