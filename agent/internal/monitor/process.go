package monitor

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type ProcessMonitor struct {
	engine   *policy.Engine
	reporter *reporter.Reporter
	stopCh   chan struct{}

	riskyApps map[string]string

	screenshotApps map[string]bool

	seenPIDs map[string]int64
}

func NewProcessMonitor(eng *policy.Engine, rep *reporter.Reporter) *ProcessMonitor {
	return &ProcessMonitor{
		engine:   eng,
		reporter: rep,
		stopCh:   make(chan struct{}),
		riskyApps: map[string]string{
			"scp":     "SSH file copy",
			"rsync":   "Remote sync",
			"curl":    "HTTP client",
			"wget":    "HTTP downloader",
			"nc":      "Netcat",
			"ncat":    "Netcat",
			"netcat":  "Netcat",
			"ftp":     "FTP client",
			"sftp":    "SFTP client",
			"rclone":  "Cloud sync",
			"s3cmd":   "S3 upload",
			"aws":     "AWS CLI",
			"gcloud":  "Google Cloud CLI",
			"azcopy":  "Azure file copy",
			"python3": "script",
			"python":  "script",
			"bash":    "shell script",
			"sh":      "shell script",
			"perl":    "Perl script",
		},
		screenshotApps: map[string]bool{
			"scrot":            true,
			"import":           true,
			"gnome-screenshot": true,
			"spectacle":        true,
			"flameshot":        true,
			"xwd":              true,
			"maim":             true,
			"shutter":          true,
			"grim":             true,
			"screenshot":       true,
		},
		seenPIDs: make(map[string]int64),
	}
}

func (m *ProcessMonitor) Start() {
	go m.watchLoop()
	log.Info().Msg("proses izleme başlatıldı")
}

func (m *ProcessMonitor) Stop() {
	close(m.stopCh)
}

func (m *ProcessMonitor) watchLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	cleanTicker := time.NewTicker(5 * time.Minute)
	defer cleanTicker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.scanProcesses()
		case <-cleanTicker.C:
			m.cleanOldPIDs()
		}
	}
}

func (m *ProcessMonitor) scanProcesses() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid := entry.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}

		comm := m.getComm(pid)
		if comm == "" {
			continue
		}

		if m.screenshotApps[comm] {
			key := pid + ":" + comm
			if m.isNewEvent(key) {
				m.reportScreenshot(pid, comm)
			}
		}

		if desc, ok := m.riskyApps[comm]; ok {
			cmdline := m.getCmdline(pid)
			if m.accessesSensitivePath(pid) {
				key := pid + ":risky:" + comm
				if m.isNewEvent(key) {
					m.reportRiskyApp(pid, comm, desc, cmdline)
				}
			}
		}
	}
}

func (m *ProcessMonitor) getComm(pid string) string {
	data, err := os.ReadFile("/proc/" + pid + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (m *ProcessMonitor) getCmdline(pid string) string {
	data, err := os.ReadFile("/proc/" + pid + "/cmdline")
	if err != nil {
		return ""
	}

	return strings.ReplaceAll(strings.TrimRight(string(data), "\x00"), "\x00", " ")
}

func (m *ProcessMonitor) accessesSensitivePath(pid string) bool {
	fdDir := fmt.Sprintf("/proc/%s/fd", pid)
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}

	sensitivePrefixes := []string{
		"/home/", "/root/", "/tmp/", "/media/", "/mnt/",
		"/etc/passwd", "/etc/shadow", "/etc/hosts",
	}

	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err != nil {
			continue
		}
		for _, prefix := range sensitivePrefixes {
			if strings.HasPrefix(link, prefix) {
				return true
			}
		}
	}
	return false
}

func (m *ProcessMonitor) readMapsTarget(pid string) []string {
	f, err := os.Open(fmt.Sprintf("/proc/%s/maps", pid))
	if err != nil {
		return nil
	}
	defer f.Close()

	var paths []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 6 {
			paths = append(paths, fields[5])
		}
	}
	return paths
}

func (m *ProcessMonitor) reportScreenshot(pid, comm string) {
	action, _, rule := m.engine.Evaluate(apitypes.EventType("screenshot_attempt"), comm)
	if rule == nil {
		return
	}
	user := m.getProcessUser(pid)
	details := map[string]string{
		"pid":    pid,
		"app":    comm,
		"user":   user,
		"action": "screenshot_taken",
	}
	enrichPolicyDetails(details, rule, action)
	notifyIfNeeded(action, rule, details)

	log.Warn().Str("app", comm).Str("pid", pid).Str("user", user).Msg("ekran görüntüsü uygulaması tespit edildi")

	m.reporter.Send(apitypes.Event{
		Type:      "screenshot_attempt",
		Severity:  apitypes.SeverityWarning,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func (m *ProcessMonitor) reportRiskyApp(pid, comm, desc, cmdline string) {
	user := m.getProcessUser(pid)

	maskedCmdline := maskSensitiveArgs(cmdline)

	details := map[string]string{
		"pid":     pid,
		"app":     comm,
		"desc":    desc,
		"cmdline": maskedCmdline,
		"user":    user,
	}

	action, _, rule := m.engine.Evaluate(apitypes.EventFileTransfer, comm+" "+cmdline)
	if rule == nil {
		return
	}
	enrichPolicyDetails(details, rule, action)
	notifyIfNeeded(action, rule, details)

	severity := apitypes.SeverityWarning
	if action == apitypes.ActionAlert || action == apitypes.ActionBlock {
		severity = apitypes.SeverityCritical
	}

	m.reporter.Send(apitypes.Event{
		Type:      "risky_process",
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func (m *ProcessMonitor) getProcessUser(pid string) string {
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return "uid:" + fields[1]
			}
		}
	}
	return "unknown"
}

func (m *ProcessMonitor) isNewEvent(key string) bool {
	now := time.Now().Unix()
	last, seen := m.seenPIDs[key]
	if seen && now-last < 300 {
		return false
	}
	m.seenPIDs[key] = now
	return true
}

func (m *ProcessMonitor) cleanOldPIDs() {
	now := time.Now().Unix()
	for k, t := range m.seenPIDs {
		if now-t > 600 {
			delete(m.seenPIDs, k)
		}
	}
}

// maskRules komut satırındaki parola/jeton değerlerini "***" ile değiştirir.
// Sıra önemlidir; her kural değerin önündeki kısmı ($1) korur.
var maskRules = []struct {
	re   *regexp.Regexp
	repl string
}{
	// scheme://user:pass@host
	{regexp.MustCompile(`(\b[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@]*):[^\s@/]+@`), "${1}:***@"},
	// Authorization: Bearer x / Basic x, X-Api-Key: x
	{regexp.MustCompile(`(?i)((?:proxy-)?authorization\s*[:=]\s*(?:(?:bearer|basic|token|digest)\s+)?|x-api-key\s*:\s*|x-auth-token\s*:\s*)[^\s"']+`), "${1}***"},
	// PASSWORD=x, DB_TOKEN=x, APP_SECRET=x (ve --password=x)
	{regexp.MustCompile(`(?i)\b([A-Za-z0-9_]*(?:password|passwd|token|secret|api_?key|access_?key|private_?key)[A-Za-z0-9_]*=)("[^"]*"|'[^']*'|\S+)`), "${1}***"},
	// --password x, --passwd=x, --token x, --secret, --api-key, -key
	{regexp.MustCompile(`(?i)(--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret|key)(?:=|\s+))("[^"]*"|'[^']*'|\S+)`), "${1}***"},
	// curl -u user:pass / --user user:pass / --proxy-user
	{regexp.MustCompile(`(?i)((?:^|\s)(?:-u\s*|--(?:proxy-)?user(?:=|\s+))["']?[^\s:"']+:)("[^"]*"|'[^']*'|[^\s"']+)`), "${1}***"},
	// sshpass -p x
	{regexp.MustCompile(`(\bsshpass\b[^|;&]*?\s-p\s+)("[^"]*"|'[^']*'|\S+)`), "${1}***"},
	// mysql -psecret (bitişik)
	{regexp.MustCompile(`((?:^|\s)-p)\S+`), "${1}***"},
}

func maskSensitiveArgs(cmdline string) string {
	for _, r := range maskRules {
		cmdline = r.re.ReplaceAllString(cmdline, r.repl)
	}
	return cmdline
}
