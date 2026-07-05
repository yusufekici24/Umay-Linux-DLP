package monitor

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type NetworkMonitor struct {
	engine   *policy.Engine
	reporter *reporter.Reporter
	stopCh   chan struct{}

	internalRanges []*net.IPNet

	prevConnections map[string]bool

	// sni pasif TLS SNI dinleyicisi — bağlantının hangi servise (alan adına)
	// gittiğini çözer; CAP_NET_RAW yoksa nil kalır, izleme IP tabanlı sürer.
	sni *SNISniffer
}

func NewNetworkMonitor(eng *policy.Engine, rep *reporter.Reporter) *NetworkMonitor {

	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
	}
	var nets []*net.IPNet
	for _, r := range privateRanges {
		_, ipNet, err := net.ParseCIDR(r)
		if err == nil {
			nets = append(nets, ipNet)
		}
	}

	return &NetworkMonitor{
		engine:          eng,
		reporter:        rep,
		stopCh:          make(chan struct{}),
		internalRanges:  nets,
		prevConnections: make(map[string]bool),
	}
}

func (m *NetworkMonitor) Start() {
	sniffer := NewSNISniffer()
	if err := sniffer.Start(); err != nil {
		log.Warn().Err(err).Msg("SNI dinleyicisi başlatılamadı (CAP_NET_RAW?), hedefler IP olarak raporlanacak")
	} else {
		m.sni = sniffer
	}
	go m.watchLoop()
	log.Info().Msg("ağ transfer izleme başlatıldı")
}

func (m *NetworkMonitor) Stop() {
	close(m.stopCh)
	if m.sni != nil {
		m.sni.Stop()
	}
}

func (m *NetworkMonitor) watchLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.checkConnections()
		}
	}
}

func (m *NetworkMonitor) checkConnections() {
	conns := m.readProcNetTCP("/proc/net/tcp")
	conns = append(conns, m.readProcNetTCP("/proc/net/tcp6")...)

	current := make(map[string]bool)
	for _, conn := range conns {
		key := conn.remoteAddr + ":" + conn.state
		current[key] = true

		if conn.state != "01" {
			continue
		}
		if m.prevConnections[key] {
			continue
		}
		if m.isInternal(conn.remoteIP) {
			continue
		}

		m.reportConnection(conn)
	}
	m.prevConnections = current
}

type tcpConn struct {
	localAddr  string
	remoteAddr string
	remoteIP   net.IP
	remotePort uint16
	state      string
}

func (m *NetworkMonitor) readProcNetTCP(path string) []tcpConn {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var conns []tcpConn
	scanner := bufio.NewScanner(f)
	scanner.Scan()

	for scanner.Scan() {
		line := strings.Fields(scanner.Text())
		if len(line) < 4 {
			continue
		}

		localAddr := line[1]
		remoteAddr := line[2]
		state := line[3]

		remoteIP, remotePort, err := parseHexAddr(remoteAddr)
		if err != nil {
			continue
		}

		conns = append(conns, tcpConn{
			localAddr:  localAddr,
			remoteAddr: remoteAddr,
			remoteIP:   remoteIP,
			remotePort: remotePort,
			state:      state,
		})
	}
	return conns
}

func parseHexAddr(hexAddr string) (net.IP, uint16, error) {
	parts := strings.Split(hexAddr, ":")
	if len(parts) != 2 {
		return nil, 0, fmt.Errorf("geçersiz adres: %s", hexAddr)
	}

	portVal, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return nil, 0, err
	}

	addrHex := parts[0]
	addrBytes, err := hex.DecodeString(addrHex)
	if err != nil {
		return nil, 0, err
	}

	if len(addrBytes) == 4 {
		return net.IP{addrBytes[3], addrBytes[2], addrBytes[1], addrBytes[0]}, uint16(portVal), nil
	}

	if len(addrBytes) == 16 {
		return net.IP(addrBytes), uint16(portVal), nil
	}
	return nil, 0, fmt.Errorf("geçersiz adres uzunluğu")
}

func (m *NetworkMonitor) isInternal(ip net.IP) bool {
	for _, r := range m.internalRanges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

func (m *NetworkMonitor) reportConnection(conn tcpConn) {
	remoteStr := fmt.Sprintf("%s:%d", conn.remoteIP, conn.remotePort)

	isUploadPort := conn.remotePort == 21 || conn.remotePort == 22 ||
		conn.remotePort == 80 || conn.remotePort == 443 ||
		conn.remotePort == 8080 || conn.remotePort == 2049

	if !isUploadPort {
		return
	}

	details := map[string]string{
		"remote_addr": remoteStr,
		"remote_port": fmt.Sprintf("%d", conn.remotePort),
		"protocol":    portProtocol(conn.remotePort),
	}

	// SNI'dan alan adı + kategori zenginleştirmesi: "hangi IP" değil
	// "hangi servis" (Google Drive, WeTransfer, ChatGPT...) görünür.
	evalTarget := remoteStr
	if m.sni != nil {
		if domain := m.sni.Lookup(conn.remoteIP.String()); domain != "" {
			details["domain"] = domain
			evalTarget = remoteStr + " " + domain
			if cat := classifyDomain(domain); cat != "" {
				details["destination_category"] = cat
			}
		}
	}

	action, _, rule := m.engine.Evaluate(apitypes.EventNetworkUpload, evalTarget)
	if rule == nil {
		return
	}
	enrichPolicyDetails(details, rule, action)
	notifyIfNeeded(action, rule, details)

	severity := apitypes.SeverityWarning
	if action == apitypes.ActionAlert || action == apitypes.ActionBlock {
		severity = apitypes.SeverityCritical
	}

	log.Debug().Str("remote", remoteStr).Str("protocol", details["protocol"]).Msg("dışa veri transferi tespit edildi")

	m.reporter.Send(apitypes.Event{
		Type:      apitypes.EventNetworkUpload,
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func portProtocol(port uint16) string {
	switch port {
	case 21:
		return "FTP"
	case 22:
		return "SSH/SCP"
	case 80:
		return "HTTP"
	case 443:
		return "HTTPS"
	case 8080:
		return "HTTP-ALT"
	case 2049:
		return "NFS"
	default:
		return "UNKNOWN"
	}
}
