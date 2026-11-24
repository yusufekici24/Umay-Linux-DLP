package monitor

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// ÖNEMLİ (araştırma sonucu): fanotify olay fd'si özgün open(2) bayraklarıyla
// değil, fanotify_init'e verilen event_f_flags ile açılır; yani fd üzerinde
// fcntl(F_GETFL) yazma niyetini GÖSTERMEZ. Açan iş parçacığı (FAN_REPORT_TID)
// çekirdekte open syscall'ında beklerken /proc/<tid>/syscall register
// argümanlarını verir (open/openat/creat bayrakları); bunu okumak
// CAP_SYS_PTRACE ister. openat2/io_uring gibi çözülemeyen durumlar
// "bilinmiyor" sayılır ve FanotifyFail ayarına göre karara bağlanır.

const defaultPermTimeout = 500 * time.Millisecond

// writeIntent açma bayraklarının yazma amaçlı olup olmadığı.
func writeIntent(flags int) bool {
	return flags&(unix.O_WRONLY|unix.O_RDWR|unix.O_TRUNC) != 0
}

// permVerdict izin kararı (true = FAN_ALLOW). flagsKnown=false (bayraklar
// çözülemedi) veya zaman aşımı → fail ayarı: "closed" ise reddet, aksi halde izin.
func permVerdict(blockedMount, flagsKnown bool, flags int, fail string) bool {
	if !blockedMount {
		return true
	}
	if !flagsKnown {
		return fail != "closed"
	}
	return !writeIntent(flags)
}

// permHandler tek bir izin olayını zaman sınırı içinde yanıtlar.
type permHandler struct {
	flagsOf func(tid int32) (int, bool)
	timeout time.Duration
	fail    string
}

// decide kararı hesaplar; flagsOf süre içinde dönmezse fail varsayılanı uygulanır.
func (h permHandler) decide(tid int32) bool {
	type res struct {
		f  int
		ok bool
	}
	ch := make(chan res, 1)
	go func() { f, ok := h.flagsOf(tid); ch <- res{f, ok} }()
	select {
	case r := <-ch:
		return permVerdict(true, r.ok, r.f, h.fail)
	case <-time.After(h.timeout):
		return permVerdict(true, false, 0, h.fail)
	}
}

// parseSyscallFlags /proc/<tid>/syscall içeriğinden open bayraklarını çıkarır
// (x86_64: open=2 flags=arg1, openat=257 flags=arg2, creat=85 → O_WRONLY|O_CREAT|O_TRUNC).
func parseSyscallFlags(line string) (int, bool) {
	f := strings.Fields(line)
	if len(f) < 4 {
		return 0, false
	}
	arg := func(i int) (int, bool) {
		v, err := strconv.ParseUint(strings.TrimPrefix(f[i], "0x"), 16, 64)
		return int(v), err == nil
	}
	switch f[0] {
	case "2":
		return arg(2)
	case "257":
		return arg(3)
	case "85":
		return unix.O_WRONLY | unix.O_TRUNC, true
	}
	return 0, false
}

func procOpenFlags(tid int32) (int, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/syscall", tid))
	if err != nil {
		return 0, false
	}
	return parseSyscallFlags(string(b))
}

func tgidOf(tid int32) int {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "Tgid:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return -1
}

// parseMountinfo /proc/self/mountinfo içinden (bağlama noktası, kaynak aygıt) çiftleri.
func parseMountinfo(content string) [][2]string {
	var out [][2]string
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		sep := -1
		for i, x := range f {
			if x == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || len(f) < sep+3 || len(f) < 5 {
			continue
		}
		mp := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(f[4])
		out = append(out, [2]string{mp, f[sep+2]})
	}
	return out
}

// usbMountpoints mountinfo'daki USB üzerindeki blok aygıt bağlama noktaları.
func usbMountpoints(mountinfo, sysRoot string) []string {
	var out []string
	for _, m := range parseMountinfo(mountinfo) {
		name, ok := strings.CutPrefix(m[1], "/dev/")
		if !ok || strings.Contains(name, "/") {
			continue
		}
		target, err := filepath.EvalSymlinks(filepath.Join(sysRoot, "class/block", name))
		if err != nil {
			continue
		}
		if _, isUSB := usbIdentityFor(sysRoot, strings.TrimPrefix(target, sysRoot)); isUSB {
			out = append(out, m[0])
		}
	}
	return out
}

// FanotifyBlocker USB ortamlarında yazma amaçlı açmaları FAN_OPEN_PERM ile reddeder.
// Yalnızca politikada usb_write="block" iken çalışır. Çekirdek tarafı arayüz
// (mark/respond) arkasında değildir ama karar mantığı permHandler/permVerdict'tedir.
type FanotifyBlocker struct {
	engine *policy.Engine
	fd     int
	stopCh chan struct{}
	mu     sync.Mutex
	marked map[string]bool
}

func NewFanotifyBlocker(eng *policy.Engine) (*FanotifyBlocker, error) {
	// FAN_MARK_MOUNT yerine FAN_MARK_FILESYSTEM: servis ProtectSystem ile kendi
	// mount namespace'inde çalışır; mount işareti o namespace'teki kopyaya
	// bağlanır ve kullanıcıların açmalarını görmez. Dosya sistemi işareti
	// namespace'ten bağımsızdır (çekirdek >= 4.20).
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_TID,
		unix.O_RDONLY|unix.O_LARGEFILE)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init: %w", err)
	}
	return &FanotifyBlocker{engine: eng, fd: fd, stopCh: make(chan struct{}), marked: map[string]bool{}}, nil
}

func (b *FanotifyBlocker) Start() {
	go b.markLoop()
	go b.readLoop()
	log.Info().Msg("fanotify yazma engeli hazır (usb_write=block ile etkinleşir)")
}

func (b *FanotifyBlocker) Stop() { close(b.stopCh); unix.Close(b.fd) }

func (b *FanotifyBlocker) markLoop() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		b.syncMarks()
		select {
		case <-b.stopCh:
			return
		case <-t.C:
		}
	}
}

func (b *FanotifyBlocker) syncMarks() {
	want := map[string]bool{}
	if b.engine.USBControl().USBWrite == "block" {
		if data, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
			for _, mp := range usbMountpoints(string(data), "/sys") {
				want[mp] = true
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for mp := range want {
		if b.marked[mp] {
			continue
		}
		if err := unix.FanotifyMark(b.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, unix.FAN_OPEN_PERM, unix.AT_FDCWD, mp); err != nil {
			log.Error().Err(err).Str("mount", mp).Msg("fanotify işareti eklenemedi")
			continue
		}
		b.marked[mp] = true
		log.Warn().Str("mount", mp).Msg("USB ortamında yazma engeli etkin")
	}
	for mp := range b.marked {
		if !want[mp] {
			_ = unix.FanotifyMark(b.fd, unix.FAN_MARK_REMOVE|unix.FAN_MARK_FILESYSTEM, unix.FAN_OPEN_PERM, unix.AT_FDCWD, mp)
			delete(b.marked, mp)
		}
	}
}

func (b *FanotifyBlocker) readLoop() {
	buf := make([]byte, 4096)
	self := os.Getpid()
	for {
		select {
		case <-b.stopCh:
			return
		default:
		}
		if n, _ := unix.Poll([]unix.PollFd{{Fd: int32(b.fd), Events: unix.POLLIN}}, 500); n <= 0 {
			continue
		}
		n, err := unix.Read(b.fd, buf)
		if err != nil || n < int(unsafe.Sizeof(unix.FanotifyEventMetadata{})) {
			continue
		}
		for off := 0; off+int(unsafe.Sizeof(unix.FanotifyEventMetadata{})) <= n; {
			ev := (*unix.FanotifyEventMetadata)(unsafe.Pointer(&buf[off]))
			if ev.Event_len < uint32(unsafe.Sizeof(*ev)) {
				break
			}
			off += int(ev.Event_len)
			if ev.Fd < 0 || ev.Mask&unix.FAN_OPEN_PERM == 0 {
				continue
			}
			go b.respond(ev.Fd, ev.Pid, self)
		}
	}
}

func (b *FanotifyBlocker) respond(fd, tid int32, self int) {
	defer unix.Close(int(fd))
	ctl := b.engine.USBControl()
	timeout := defaultPermTimeout
	if ctl.FanotifyTimeoutMs > 0 {
		timeout = time.Duration(ctl.FanotifyTimeoutMs) * time.Millisecond
	}
	allow := true
	if tgidOf(tid) != self && ctl.USBWrite == "block" { // ajanın kendi G/Ç'si (karantina) engellenmez
		allow = permHandler{flagsOf: procOpenFlags, timeout: timeout, fail: ctl.FanotifyFail}.decide(tid)
	}
	resp := unix.FanotifyResponse{Fd: fd, Response: unix.FAN_ALLOW}
	if !allow {
		resp.Response = unix.FAN_DENY
		var p [256]byte
		if n, err := unix.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd), p[:]); err == nil {
			log.Warn().Str("path", string(p[:n])).Int32("tid", tid).Msg("USB ortamına yazma açması reddedildi")
		}
	}
	_, _ = unix.Write(b.fd, (*[unsafe.Sizeof(resp)]byte)(unsafe.Pointer(&resp))[:])
}
