package monitor

import (
	"fmt"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

// ClipboardMonitor pano metnini kullanıcı oturumundaki daemon'dan IPC ile alır
// (O10: root servis oturum ortamı olmadan panoyu okuyamıyordu). Tarama ve
// politika değerlendirmesi burada kalır; olayın kullanıcısı SO_PEERCRED'den
// gelir, daemon'un beyanına güvenilmez.
type ClipboardMonitor struct {
	engine   *policy.Engine
	reporter *reporter.Reporter
}

func NewClipboardMonitor(eng *policy.Engine, rep *reporter.Reporter, _ *OCRScanner) *ClipboardMonitor {
	return &ClipboardMonitor{engine: eng, reporter: rep}
}

// Start pano işleyicisini IPC sunucusuna bağlar (StartLocalIPC'den önce).
func (m *ClipboardMonitor) Start() {
	localNotify.SetClipboardHandler(m.handle)
	log.Info().Msg("clipboard izleme etkin: metin kullanıcı oturumu daemon'undan IPC ile alınır")
}

func (m *ClipboardMonitor) Stop() { localNotify.SetClipboardHandler(nil) }

// handle uid'in panosundan gelen metni tarar ve politikayı uygular.
func (m *ClipboardMonitor) handle(uid uint32, content string) {
	matches := ScanText(content)
	if len(matches) == 0 {
		return
	}

	types := make([]string, 0, len(matches))
	for _, mt := range matches {
		types = append(types, mt.Type)
	}

	details := map[string]string{
		"source":      "clipboard",
		"uid":         fmt.Sprintf("%d", uid),
		"match_count": fmt.Sprintf("%d", len(matches)),
		"match_types": strings.Join(uniqueStrings(types), ","),
		"content_len": fmt.Sprintf("%d", len(content)),
	}
	details["matched_value"] = matches[0].Value

	action, _, rule := m.engine.Evaluate(apitypes.EventFileTransfer, content)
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
