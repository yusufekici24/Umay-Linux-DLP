package monitor

import (
	"encoding/binary"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// Linux proc connector sabitleri (linux/connector.h, linux/cn_proc.h).
const (
	cnIdxProc         = 0x1
	cnValProc         = 0x1
	procCnMcastListen = 1
	procEventExec     = 0x00000002
)

// auditedCommands izlenen komutları kategoriye eşler. Kullanıcı seçimi:
// hesap/yetki yönetimi, veri sızdırma araçları, sistem/kalıcılık/disk.
// (Paket yönetimi kasıtlı dahil değil.) İleride sunucudan güncellenebilir.
var auditedCommands = map[string]string{
	// Hesap / yetki yönetimi
	"useradd": "hesap", "adduser": "hesap", "userdel": "hesap", "deluser": "hesap",
	"usermod": "hesap", "passwd": "hesap", "chage": "hesap", "gpasswd": "hesap",
	"groupadd": "hesap", "groupdel": "hesap", "groupmod": "hesap", "newusers": "hesap",
	"sudo": "yetki", "su": "yetki", "visudo": "yetki", "pkexec": "yetki", "chpasswd": "yetki",

	// Veri sızdırma araçları
	"scp": "sizdirma", "sftp": "sizdirma", "rsync": "sizdirma", "curl": "sizdirma",
	"wget": "sizdirma", "nc": "sizdirma", "ncat": "sizdirma", "netcat": "sizdirma",
	"ftp": "sizdirma", "rclone": "sizdirma", "s3cmd": "sizdirma", "aws": "sizdirma",
	"gcloud": "sizdirma", "azcopy": "sizdirma", "ssh": "sizdirma",

	// Sistem / kalıcılık / disk
	"systemctl": "sistem", "crontab": "sistem", "at": "sistem", "mount": "sistem",
	"umount": "sistem", "iptables": "sistem", "nft": "sistem", "dd": "sistem",
	"cryptsetup": "sistem", "shred": "sistem", "chattr": "sistem", "setcap": "sistem",
	"modprobe": "sistem", "insmod": "sistem", "fdisk": "sistem", "parted": "sistem",
}

// classify komutu (executable taban adı) izlenen kümeye göre sınıflandırır.
func classify(base string) (string, bool) {
	if cat, ok := auditedCommands[base]; ok {
		return cat, true
	}
	// mkfs, mkfs.ext4, mkfs.xfs ... → disk biçimlendirme.
	if strings.HasPrefix(base, "mkfs") {
		return "sistem", true
	}
	return "", false
}

// CommandMonitor netlink proc connector ile çekirdekten gerçek-zamanlı execve
// olaylarını dinler ve izlenen hassas komutları (CommandAuditing açıkken)
// istemci logu olarak sunucuya raporlar. 5sn'lik /proc taramasının aksine kısa
// ömürlü komutları da yakalar. CAP_NET_ADMIN gerektirir.
type CommandMonitor struct {
	reporter *reporter.Reporter
	features *policy.FeatureFlags

	fd       int
	stopOnce sync.Once
	stopped  bool
	mu       sync.Mutex
}

// NewCommandMonitor netlink soketini açar ve abone olur. CAP_NET_ADMIN yoksa
// veya çekirdek desteklemiyorsa hata döner (çağıran izlemeyi devre dışı sayar).
func NewCommandMonitor(rep *reporter.Reporter, features *policy.FeatureFlags) (*CommandMonitor, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM, unix.NETLINK_CONNECTOR)
	if err != nil {
		return nil, err
	}
	addr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc}
	if err := unix.Bind(fd, addr); err != nil {
		unix.Close(fd)
		return nil, err
	}
	m := &CommandMonitor{reporter: rep, features: features, fd: fd}
	if err := m.subscribe(); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return m, nil
}

func (m *CommandMonitor) Start() {
	go m.readLoop()
	log.Info().Msg("komut denetçisi (netlink proc connector) başlatıldı")
}

func (m *CommandMonitor) Stop() {
	m.stopOnce.Do(func() {
		m.mu.Lock()
		m.stopped = true
		m.mu.Unlock()
		unix.Close(m.fd) // bloklayan Recvfrom'u uyandırır
	})
}

// subscribe çekirdeğe PROC_CN_MCAST_LISTEN mesajı göndererek exec olaylarına
// abone olur. Mesaj: nlmsghdr(16) + cn_msg(20) + op(4).
func (m *CommandMonitor) subscribe() error {
	const cnDataLen = 4
	total := unix.NLMSG_HDRLEN + 20 + cnDataLen
	buf := make([]byte, total)

	// nlmsghdr
	binary.LittleEndian.PutUint32(buf[0:], uint32(total))
	binary.LittleEndian.PutUint16(buf[4:], uint16(unix.NLMSG_DONE))
	binary.LittleEndian.PutUint16(buf[6:], 0)
	binary.LittleEndian.PutUint32(buf[8:], 0)
	binary.LittleEndian.PutUint32(buf[12:], uint32(unix.Getpid()))

	// cn_msg
	off := unix.NLMSG_HDRLEN
	binary.LittleEndian.PutUint32(buf[off:], cnIdxProc)
	binary.LittleEndian.PutUint32(buf[off+4:], cnValProc)
	binary.LittleEndian.PutUint32(buf[off+8:], 0)  // seq
	binary.LittleEndian.PutUint32(buf[off+12:], 0) // ack
	binary.LittleEndian.PutUint16(buf[off+16:], cnDataLen)
	binary.LittleEndian.PutUint16(buf[off+18:], 0)
	binary.LittleEndian.PutUint32(buf[off+20:], procCnMcastListen)

	return unix.Sendto(m.fd, buf, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func (m *CommandMonitor) readLoop() {
	buf := make([]byte, 8192)
	for {
		n, _, err := unix.Recvfrom(m.fd, buf, 0)
		if err != nil {
			m.mu.Lock()
			stopped := m.stopped
			m.mu.Unlock()
			if stopped {
				return
			}
			if err == unix.EINTR {
				continue
			}
			log.Warn().Err(err).Msg("komut denetçisi netlink okuma hatası, durduruluyor")
			return
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			m.handle(msg.Data)
		}
	}
}

// handle bir netlink mesajının cn_msg+proc_event yükünü ayrıştırır. Layout:
//
//	[0:20]  cn_msg başlığı
//	[20:24] proc_event.what
//	[24:28] cpu, [28:36] timestamp_ns
//	[36:40] exec.process_pid, [40:44] exec.process_tgid
func (m *CommandMonitor) handle(data []byte) {
	if tgid, ok := parseExecTgid(data); ok {
		m.inspect(tgid)
	}
}

// parseExecTgid cn_msg+proc_event yükünden, yalnızca EXEC olayıysa sürecin
// tgid'ini çıkarır. Saf fonksiyon (test edilebilir).
func parseExecTgid(data []byte) (int, bool) {
	if len(data) < 44 {
		return 0, false
	}
	if binary.LittleEndian.Uint32(data[20:24]) != procEventExec {
		return 0, false
	}
	return int(binary.LittleEndian.Uint32(data[40:44])), true
}

func (m *CommandMonitor) inspect(pid int) {
	cmdline := readProcCmdline(pid)
	if cmdline == "" {
		return
	}
	base := commandBase(cmdline)
	category, ok := classify(base)
	if !ok {
		return
	}
	// Feature flag kapalıysa (sunucudan kapatılmış) loglama. Soket açık kalır,
	// böylece tekrar açıldığında anında devreye girer.
	if m.features != nil && !m.features.CommandAuditing() {
		return
	}

	realUser, uid := procRealUser(pid)
	loginUser := procLoginUser(pid)

	severity := apitypes.SeverityWarning
	if category == "hesap" || category == "yetki" {
		severity = apitypes.SeverityCritical
	}

	details := map[string]string{
		"command":  base,
		"category": category,
		"cmdline":  maskSensitiveArgs(cmdline),
		"user":     realUser,
		"uid":      uid,
		"pid":      strconv.Itoa(pid),
	}
	if loginUser != "" {
		details["login_user"] = loginUser
	}

	log.Warn().
		Str("command", base).
		Str("category", category).
		Str("user", realUser).
		Str("login_user", loginUser).
		Str("cmdline", details["cmdline"]).
		Msg("izlenen komut çalıştırıldı")

	m.reporter.Send(apitypes.Event{
		Type:      "command_executed",
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func readProcCmdline(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(data), "\x00"), "\x00", " "))
}

// commandBase argv[0]'ın taban adını döner (yol soyularak). Örn.
// "/usr/sbin/useradd -m x" → "useradd".
func commandBase(cmdline string) string {
	first := cmdline
	if i := strings.IndexByte(cmdline, ' '); i >= 0 {
		first = cmdline[:i]
	}
	return filepath.Base(first)
}

// procRealUser sürecin gerçek (real) UID'ini ve kullanıcı adını döner.
func procRealUser(pid int) (string, string) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return "unknown", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return usernameForUID(fields[1]), fields[1]
			}
		}
	}
	return "unknown", ""
}

// procLoginUser /proc/<pid>/loginuid'den oturum açan asıl kullanıcıyı döner
// (sudo/su altında bile kim olduğu). Tanımsızsa boş döner.
func procLoginUser(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/loginuid")
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(data))
	if s == "" || s == "4294967295" { // (uid_t)-1 → login uid yok
		return ""
	}
	return usernameForUID(s)
}

func usernameForUID(uid string) string {
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return "uid:" + uid
}
