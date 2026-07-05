package monitor

import (
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type ClipboardMonitor struct {
	engine     *policy.Engine
	reporter   *reporter.Reporter
	ocrScanner *OCRScanner
	stopCh     chan struct{}
	lastHash   string
	tool       string
}

func NewClipboardMonitor(eng *policy.Engine, rep *reporter.Reporter, ocr *OCRScanner) *ClipboardMonitor {
	m := &ClipboardMonitor{
		engine:     eng,
		reporter:   rep,
		ocrScanner: ocr,
		stopCh:     make(chan struct{}),
	}
	m.tool = m.detectTool()
	return m
}

func (m *ClipboardMonitor) IsAvailable() bool {
	return m.tool != ""
}

func (m *ClipboardMonitor) Start() {
	if !m.IsAvailable() {
		log.Warn().Msg("clipboard izleme devre dışı: xclip/xsel/wl-paste bulunamadı")
		return
	}
	go m.watchLoop()
	log.Info().Str("tool", m.tool).Msg("clipboard izleme başlatıldı")
}

func (m *ClipboardMonitor) Stop() {
	close(m.stopCh)
}

func (m *ClipboardMonitor) watchLoop() {

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.check()
		}
	}
}

func (m *ClipboardMonitor) check() {
	content, err := m.readClipboard()
	if err != nil || content == "" {
		return
	}

	hash := quickHash(content)
	if hash == m.lastHash {
		return
	}
	m.lastHash = hash

	matches := ScanText(content)
	if len(matches) == 0 {
		return
	}

	types := make([]string, 0, len(matches))
	for _, m := range matches {
		types = append(types, m.Type)
	}

	details := map[string]string{
		"source":      "clipboard",
		"match_count": fmt.Sprintf("%d", len(matches)),
		"match_types": strings.Join(uniqueStrings(types), ","),
		"content_len": fmt.Sprintf("%d", len(content)),
	}

	if len(matches) > 0 {
		details["matched_value"] = matches[0].Value
	}

	action, _, rule := m.engine.Evaluate(apitypes.EventFileTransfer, content[:min(len(content), 500)])
	if rule == nil {
		return
	}
	enrichPolicyDetails(details, rule, action)
	notifyIfNeeded(action, rule, details)

	severity := apitypes.SeverityCritical
	log.Warn().
		Str("types", details["match_types"]).
		Str("matched", details["matched_value"]).
		Msg("clipboard: hassas veri kopyalandı")

	m.reporter.Send(apitypes.Event{
		Type:      "clipboard_sensitive",
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func (m *ClipboardMonitor) readClipboard() (string, error) {
	var cmd *exec.Cmd

	switch m.tool {
	case "xclip":
		cmd = exec.Command("xclip", "-selection", "clipboard", "-o")
	case "xsel":
		cmd = exec.Command("xsel", "--clipboard", "--output")
	case "wl-paste":
		cmd = exec.Command("wl-paste", "--no-newline")
	default:
		return "", fmt.Errorf("clipboard aracı bulunamadı")
	}

	out, err := cmd.Output()
	if err != nil {
		return "", nil
	}

	content := strings.TrimSpace(string(out))

	if len(content) > 1024*1024 {
		return content[:1024*1024], nil
	}
	return content, nil
}

func (m *ClipboardMonitor) detectTool() string {
	for _, tool := range []string{"xclip", "xsel", "wl-paste"} {
		if _, err := exec.LookPath(tool); err == nil {
			return tool
		}
	}
	return ""
}

func quickHash(s string) string {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return fmt.Sprintf("%x", h)
}
