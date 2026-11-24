package monitor

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/linuxdlp/agent/internal/localnotify"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

type usbIdentity struct {
	VID, PID, Serial string
	SysDir           string // idVendor dosyasını içeren /sys/.../usbN-M dizini
}

func (i usbIdentity) vidpid() string { return i.VID + ":" + i.PID }

// usbIdentityFor blok aygıtının DEVPATH'inden yukarı çıkarak USB aygıt dizinini
// (idVendor içeren) bulur. Çekirdek uevent'i (netlink grup 1) udev'in ID_*
// özelliklerini taşımaz; bu yüzden kimlik doğrudan sysfs'ten okunur.
func usbIdentityFor(sysRoot, devpath string) (usbIdentity, bool) {
	dir := filepath.Join(sysRoot, devpath)
	for dir != sysRoot && dir != "/" && dir != "." {
		if b, err := os.ReadFile(filepath.Join(dir, "idVendor")); err == nil {
			rd := func(n string) string {
				v, _ := os.ReadFile(filepath.Join(dir, n))
				return strings.TrimSpace(string(v))
			}
			return usbIdentity{
				VID: strings.ToLower(strings.TrimSpace(string(b))), PID: strings.ToLower(rd("idProduct")),
				Serial: rd("serial"), SysDir: dir,
			}, true
		}
		dir = filepath.Dir(dir)
	}
	return usbIdentity{}, false
}

// usbListed izin listesi eşleşmesi: vid:pid büyük/küçük harf duyarsız; girdide
// serial varsa cihazın serial'i tam eşleşmeli (boş serial eşleşmez).
func usbListed(list []apitypes.USBAllowEntry, id usbIdentity) bool {
	for _, e := range list {
		if strings.ToLower(strings.TrimSpace(e.VIDPID)) != id.vidpid() {
			continue
		}
		if e.Serial == "" || e.Serial == id.Serial {
			return true
		}
	}
	return false
}

type usbAction string

const (
	usbActNone        usbAction = ""
	usbActDeauthorize usbAction = "deauthorize"
	usbActReadOnly    usbAction = "readonly"
)

// usbDecide moda göre uygulanacak eylemi verir.
func usbDecide(c apitypes.USBControl, id usbIdentity) usbAction {
	if usbListed(c.Allowlist, id) {
		return usbActNone
	}
	switch c.Mode {
	case apitypes.USBModeBlockUnlisted:
		return usbActDeauthorize
	case apitypes.USBModeReadonlyUnlisted:
		return usbActReadOnly
	}
	return usbActNone
}

// usbEnforcer sysfs/ioctl çağrılarını arayüz arkasına alır (testte sahte).
type usbEnforcer struct {
	writeFile func(path string, data []byte) error
	setRO     func(devnode string) error
}

func newUSBEnforcer() usbEnforcer {
	return usbEnforcer{
		writeFile: func(p string, d []byte) error { return os.WriteFile(p, d, 0) },
		setRO:     blkSetRO,
	}
}

// blkSetRO BLKROSET ioctl'ü (blockdev --setro). Çekirdek CAP_SYS_ADMIN ister.
// shortcut: zaten bağlı (mount) aygıt için MS_REMOUNT yapılmaz (mount syscall'ı
// unit'te kapalı); udev "add" anında aygıt henüz bağlı değildir.
func blkSetRO(devnode string) error {
	fd, err := unix.Open(devnode, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.IoctlSetPointerInt(fd, unix.BLKROSET, 1)
}

func (e usbEnforcer) apply(act usbAction, id usbIdentity, devnode string) error {
	switch act {
	case usbActDeauthorize:
		return e.writeFile(filepath.Join(id.SysDir, "authorized"), []byte("0"))
	case usbActReadOnly:
		return e.setRO(devnode)
	}
	return nil
}

// notifyActiveUsers oturumu açık tüm kullanıcılara (/run/user/<uid>) bildirim
// gönderir; aygıt olayı belirli bir kullanıcıya bağlanamaz.
func notifyActiveUsers(title, body string) {
	ents, _ := os.ReadDir("/run/user")
	for _, e := range ents {
		if uid, ok := localnotify.UIDFromString(e.Name()); ok {
			localNotify.Notify(uid, title, body)
		}
	}
}

// handleUSBControl blok "add" olayında USB denetimini uygular ve olay
// ayrıntılarını doldurur. true dönerse bir eylem uygulanmış/denenmiştir.
func handleUSBControl(c apitypes.USBControl, enf usbEnforcer, sysRoot, devnode, devpath string, details map[string]string) bool {
	if c.Mode == "" || c.Mode == apitypes.USBModeOff {
		return false
	}
	id, ok := usbIdentityFor(sysRoot, devpath)
	if !ok {
		return false // USB olmayan blok aygıt
	}
	details["usb_vid_pid"], details["usb_serial"], details["usb_control_mode"] = id.vidpid(), id.Serial, c.Mode
	act := usbDecide(c, id)
	if act == usbActNone {
		details["usb_enforcement"] = "none"
		return false
	}
	if err := enf.apply(act, id, devnode); err != nil {
		details["usb_enforcement"], details["usb_enforcement_error"] = "failed", err.Error()
		log.Error().Err(err).Str("vid_pid", id.vidpid()).Msg("USB denetimi uygulanamadı")
		return true
	}
	details["usb_enforcement"] = string(act)
	log.Warn().Str("vid_pid", id.vidpid()).Str("action", string(act)).Msg("izin listesinde olmayan USB aygıtı engellendi")
	msg := "İzin listesinde olmayan USB aygıtı yetkisizleştirildi."
	if act == usbActReadOnly {
		msg = "İzin listesinde olmayan USB aygıtı salt okunur yapıldı."
	}
	notifyActiveUsers("LinuxDLP — USB Aygıtı Engellendi", msg+"\nAygıt: "+id.vidpid())
	return true
}
