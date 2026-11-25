package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/linuxdlp/agent/pkg/apitypes"
	"golang.org/x/sys/unix"
)

func TestUSBListed(t *testing.T) {
	list := []apitypes.USBAllowEntry{{VIDPID: "0781:5581"}, {VIDPID: "ABCD:0001", Serial: "S123"}}
	cases := []struct {
		vid, pid, ser string
		want          bool
	}{
		{"0781", "5581", "", true},
		{"0781", "5581", "anything", true},
		{"abcd", "0001", "S123", true},
		{"abcd", "0001", "s123", false}, // serial büyük/küçük harf duyarlı
		{"abcd", "0001", "", false},
		{"abcd", "0002", "S123", false},
		{"1111", "2222", "", false},
	}
	for _, c := range cases {
		if got := usbListed(list, usbIdentity{VID: c.vid, PID: c.pid, Serial: c.ser}); got != c.want {
			t.Errorf("%v: got %v want %v", c, got, c.want)
		}
	}
	if !usbListed([]apitypes.USBAllowEntry{{VIDPID: " 0781:5581 "}}, usbIdentity{VID: "0781", PID: "5581"}) {
		t.Error("boşluk kırpılmalı")
	}
}

func TestUSBDecide(t *testing.T) {
	id := usbIdentity{VID: "1111", PID: "2222"}
	ok := usbIdentity{VID: "0781", PID: "5581"}
	list := []apitypes.USBAllowEntry{{VIDPID: "0781:5581"}}
	cases := []struct {
		mode string
		id   usbIdentity
		want usbAction
	}{
		{"off", id, usbActNone},
		{"audit", id, usbActNone},
		{"block_unlisted", id, usbActDeauthorize},
		{"block_unlisted", ok, usbActNone},
		{"readonly_unlisted", id, usbActReadOnly},
		{"readonly_unlisted", ok, usbActNone},
		{"bilinmeyen", id, usbActNone},
	}
	for _, c := range cases {
		if got := usbDecide(apitypes.USBControl{Mode: c.mode, Allowlist: list}, c.id); got != c.want {
			t.Errorf("%s: got %q want %q", c.mode, got, c.want)
		}
	}
}

// sahte sysfs ağacı: /sys/devices/usb1/1-1/{idVendor,idProduct,serial} + 1-1:1.0/host0/block/sdb
func fakeSys(t *testing.T) (root, devpath string) {
	root = t.TempDir()
	dev := filepath.Join(root, "devices/usb1/1-1")
	blk := filepath.Join(dev, "1-1:1.0/host0/block/sdb")
	os.MkdirAll(blk, 0o755)
	os.WriteFile(filepath.Join(dev, "idVendor"), []byte("1111\n"), 0o644)
	os.WriteFile(filepath.Join(dev, "idProduct"), []byte("AAAA\n"), 0o644)
	os.WriteFile(filepath.Join(dev, "serial"), []byte("SER1\n"), 0o644)
	os.WriteFile(filepath.Join(dev, "authorized"), []byte("1"), 0o644)
	return root, "/devices/usb1/1-1/1-1:1.0/host0/block/sdb"
}

func TestHandleUSBControlWritesAuthorized(t *testing.T) {
	root, devpath := fakeSys(t)
	var wrote = map[string]string{}
	enf := usbEnforcer{
		writeFile: func(p string, d []byte) error { wrote[p] = string(d); return nil },
		setRO:     func(string) error { t.Error("setRO çağrılmamalı"); return nil },
	}
	d := map[string]string{}
	c := apitypes.USBControl{Mode: "block_unlisted", Allowlist: []apitypes.USBAllowEntry{{VIDPID: "0781:5581"}}}
	if !handleUSBControl(c, enf, root, "/dev/sdb", devpath, d) {
		t.Fatal("eylem bekleniyordu")
	}
	want := filepath.Join(root, "devices/usb1/1-1/authorized")
	if wrote[want] != "0" || d["usb_enforcement"] != "deauthorize" || d["usb_vid_pid"] != "1111:aaaa" {
		t.Fatalf("wrote=%v d=%v", wrote, d)
	}
	// izin listesindeki aygıt: yazma yok
	wrote = map[string]string{}
	c.Allowlist = append(c.Allowlist, apitypes.USBAllowEntry{VIDPID: "1111:AAAA", Serial: "SER1"})
	if handleUSBControl(c, enf, root, "/dev/sdb", devpath, map[string]string{}) || len(wrote) != 0 {
		t.Fatal("listedeki aygıt engellenmemeli")
	}
}

func TestHandleUSBControlReadonly(t *testing.T) {
	root, devpath := fakeSys(t)
	var ro string
	enf := usbEnforcer{
		writeFile: func(string, []byte) error { t.Error("authorized yazılmamalı"); return nil },
		setRO:     func(n string) error { ro = n; return nil },
	}
	d := map[string]string{}
	if !handleUSBControl(apitypes.USBControl{Mode: "readonly_unlisted"}, enf, root, "/dev/sdb", devpath, d) || ro != "/dev/sdb" || d["usb_enforcement"] != "readonly" {
		t.Fatalf("ro=%q d=%v", ro, d)
	}
}

func TestFanotifyVerdict(t *testing.T) {
	cases := []struct {
		name        string
		blocked, kn bool
		flags       int
		fail        string
		wantAllow   bool
	}{
		{"yazma engelli mount", true, true, unix.O_WRONLY, "", false},
		{"rdwr", true, true, unix.O_RDWR, "", false},
		{"trunc", true, true, unix.O_RDONLY | unix.O_TRUNC, "", false},
		{"okuma", true, true, unix.O_RDONLY, "", true},
		{"engelsiz mount yazma", false, true, unix.O_WRONLY, "", true},
		{"bilinmiyor varsayılan açık", true, false, 0, "", true},
		{"bilinmiyor closed", true, false, 0, "closed", false},
	}
	for _, c := range cases {
		if got := permVerdict(c.blocked, c.kn, c.flags, c.fail); got != c.wantAllow {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestPermHandlerTimeout(t *testing.T) {
	slow := func(int32) (int, bool) { time.Sleep(300 * time.Millisecond); return unix.O_WRONLY, true }
	if !(permHandler{flagsOf: slow, timeout: 20 * time.Millisecond, fail: "open"}).decide(1) {
		t.Error("zaman aşımı + open → izin")
	}
	if (permHandler{flagsOf: slow, timeout: 20 * time.Millisecond, fail: "closed"}).decide(1) {
		t.Error("zaman aşımı + closed → red")
	}
	fast := func(int32) (int, bool) { return unix.O_RDWR, true }
	if (permHandler{flagsOf: fast, timeout: time.Second}).decide(1) {
		t.Error("yazma → red")
	}
}

func TestParseSyscallFlags(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"257 0xffffff9c 0x7ffd1 0x241 0x1b6 0x7ffe 0x7f00", 0x241, true},
		{"2 0x7ffd1 0x0 0x1b6 0 0 0 0x7ffe 0x7f00", 0, true},
		{"437 0x1 0x2 0x3 0x4 0 0 0 0", 0, false}, // openat2: bilinmiyor
		{"running", 0, false},
	}
	for _, c := range cases {
		got, ok := parseSyscallFlags(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%q: got %v,%v", c.in, got, ok)
		}
	}
}

func TestUSBMountpoints(t *testing.T) {
	root, devpath := fakeSys(t)
	os.MkdirAll(filepath.Join(root, "class/block"), 0o755)
	os.Symlink(filepath.Join(root, devpath), filepath.Join(root, "class/block/sdb1"))
	mi := "30 25 8:17 / /media/u\\040sb rw - vfat /dev/sdb1 rw\n31 25 8:1 / / rw - ext4 /dev/nvme0n1p1 rw\n"
	got := usbMountpoints(mi, root)
	if len(got) != 1 || got[0] != "/media/u sb" {
		t.Fatalf("got %v", got)
	}
}

func TestSpoolJobIDAndCancel(t *testing.T) {
	if spoolJobID("c00042") != "42" || spoolJobID("cabc") != "" || spoolJobID("c00000") != "" {
		t.Error("spoolJobID")
	}
}
