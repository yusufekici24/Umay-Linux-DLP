package monitor

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

type USBMonitor struct {
	engine   *policy.Engine
	reporter *reporter.Reporter
	fd       int
	enforcer usbEnforcer
	stopCh   chan struct{}
}

func NewUSBMonitor(eng *policy.Engine, rep *reporter.Reporter) (*USBMonitor, error) {

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 15)
	if err != nil {
		return nil, fmt.Errorf("netlink soketi oluşturulamadı: %w", err)
	}

	addr := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: 1,
	}
	if err := unix.Bind(fd, addr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("netlink bind hatası: %w", err)
	}

	return &USBMonitor{
		engine:   eng,
		reporter: rep,
		fd:       fd,
		enforcer: newUSBEnforcer(),
		stopCh:   make(chan struct{}),
	}, nil
}

func (m *USBMonitor) Start() {
	go m.readLoop()
	log.Info().Msg("USB/depolama izleme başlatıldı")
}

func (m *USBMonitor) Stop() {
	close(m.stopCh)
	unix.Close(m.fd)
}

func (m *USBMonitor) readLoop() {
	buf := make([]byte, 4096)
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}

		tv := syscall.Timeval{Sec: 0, Usec: 100000}
		setsockoptTimeval(m.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

		n, _, err := unix.Recvfrom(m.fd, buf, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return
		}
		if n == 0 {
			continue
		}

		m.parseUdevEvent(buf[:n])
	}
}

func (m *USBMonitor) parseUdevEvent(data []byte) {

	parts := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	if len(parts) == 0 {
		return
	}

	kvs := make(map[string]string)
	for _, part := range parts {
		if idx := strings.IndexByte(part, '='); idx > 0 {
			kvs[part[:idx]] = part[idx+1:]
		}
	}

	subsystem := kvs["SUBSYSTEM"]
	action := kvs["ACTION"]
	devtype := kvs["DEVTYPE"]

	if subsystem != "block" {
		return
	}
	if devtype != "disk" && devtype != "partition" {
		return
	}
	if action != "add" && action != "remove" {
		return
	}

	details := map[string]string{
		"subsystem": subsystem,
		"action":    action,
		"devtype":   devtype,
		"devname":   kvs["DEVNAME"],
		"devpath":   kvs["DEVPATH"],
		"id_vendor": kvs["ID_VENDOR"],
		"id_model":  kvs["ID_MODEL"],
		"id_serial": kvs["ID_SERIAL"],
	}

	if action == "add" && kvs["DEVNAME"] != "" {
		if handleUSBControl(m.engine.USBControl(), m.enforcer, "/sys", "/dev/"+kvs["DEVNAME"], kvs["DEVPATH"], details) &&
			details["usb_enforcement"] != "" {
			m.reporter.Send(apitypes.Event{
				Type: apitypes.EventUSBConnect, Severity: apitypes.SeverityCritical,
				Details: details, Timestamp: time.Now().UTC(),
			})
			return
		}
	}

	content := fmt.Sprintf("%s %s %s", kvs["DEVNAME"], kvs["ID_VENDOR"], kvs["ID_MODEL"])
	policyAction, _, rule := m.engine.Evaluate(apitypes.EventUSBConnect, content)
	if rule == nil {
		return
	}
	enrichPolicyDetails(details, rule, policyAction)
	notifyIfNeeded(policyAction, rule, details)

	severity := apitypes.SeverityWarning
	if action == "add" && policyAction == apitypes.ActionAlert {
		severity = apitypes.SeverityCritical
	}

	eventType := apitypes.EventUSBConnect
	if action == "add" {
		log.Info().Str("dev", kvs["DEVNAME"]).Str("vendor", kvs["ID_VENDOR"]).Msg("USB depolama bağlandı")
	}

	m.reporter.Send(apitypes.Event{
		Type:      eventType,
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func setsockoptTimeval(fd, level, opt int, tv *syscall.Timeval) error {
	_, _, errno := unix.Syscall6(
		unix.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(level),
		uintptr(opt),
		uintptr(unsafe.Pointer(tv)),
		unsafe.Sizeof(*tv),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func MonitorUSBMount(mountPath string, eng *policy.Engine, rep *reporter.Reporter) {
	if _, err := os.Stat(mountPath); err != nil {
		return
	}

	fm, err := NewFileMonitor(
		[]string{mountPath},
		nil,
		100,
		eng,
		rep,
	)
	if err != nil {
		log.Error().Err(err).Str("mount", mountPath).Msg("USB mount izleme başlatılamadı")
		return
	}
	fm.Start()

	go func() {
		for {
			time.Sleep(5 * time.Second)
			if _, err := os.Stat(mountPath); os.IsNotExist(err) {
				fm.Stop()
				log.Info().Str("mount", mountPath).Msg("USB mount izleme durduruldu")
				return
			}
		}
	}()
}
