package monitor

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

type FileMonitor struct {
	watchPaths   []string
	excludePaths []string
	maxSizeBytes int64
	engine       *policy.Engine
	reporter     *reporter.Reporter
	fpDB         *FingerprintDB
	fd           int
	stopCh       chan struct{}

	// watchMu, wds ve watched'ı korur: readLoop (IN_CREATE ile yeni dizin ekler,
	// IN_IGNORED ile siler) ile rescanLoop eşzamanlı çalışır.
	watchMu sync.Mutex
	wds     map[int]string // watch descriptor -> dizin yolu
	watched map[string]int // dizin yolu -> watch descriptor (mükerrer izlemeyi önler)

	recentMu   sync.Mutex
	recentSeen map[string]time.Time
}

// MediaMountRoots çıkarılabilir ortamların (USB, harici disk) tipik olarak
// bağlandığı köklerdir. DLP'nin veri sızıntısı izlemesinin çekirdeği bu yollar
// olduğundan yapılandırma bunları atlasa bile her zaman izlemeye eklenir ve
// isExcluded bunları geniş varsayılan hariç tutmalardan (/run gibi) muaf tutar.
var MediaMountRoots = []string{"/media", "/run/media", "/mnt"}

// WithFingerprints doküman parmak izi eşlemesini etkinleştirir; içerik
// taramasında korunan dokümanların birebir/kısmi kopyaları tespit edilir.
func (m *FileMonitor) WithFingerprints(db *FingerprintDB) *FileMonitor {
	m.fpDB = db
	return m
}

var defaultExcludeSubstrings = []string{

	"/.mozilla/firefox/", "/Cache/", "/cache2/", "/CachedData/", "/Code Cache/",
	"/GPUCache/", "/Service Worker/", "/IndexedDB/", "/Local Storage/", "/blob_storage/",
	"/.config/google-chrome/", "/.config/chromium/", "/.config/microsoft-edge/",
	"/.config/BraveSoftware/", "/.config/opera/", "/.config/vivaldi/",
	"/.config/discord/", "/.config/Slack/", "/.config/Code/", "/.config/Cursor/",

	"/.vscode/", "/.vscode-server/", "/.idea/", "/.cursor/",
	"/node_modules/", "/.git/", "/.svn/", "/.hg/",
	"/__pycache__/", "/.venv/", "/venv/", "/.tox/", "/.mypy_cache/", "/.pytest_cache/",
	"/.ruff_cache/", "/target/", "/build/", "/dist/", "/.next/", "/.nuxt/", "/.parcel-cache/",
	"/go/pkg/mod/", "/.cargo/registry/", "/.gradle/", "/.m2/",

	"/.npm/", "/.yarn/", "/.pnpm-store/", "/.deno/", "/.bun/",
	"/.rustup/", "/.nvm/", "/.pyenv/", "/.rbenv/", "/.sdkman/", "/.local/pipx/",
	"/.docker/", "/.kube/cache/", "/.minikube/", "/.terraform/",

	"/.cache/", "/.local/share/Trash/", "/.thumbnails/", "/.thumbnails",
	"/.local/share/recently-used.xbel", "/.local/state/", "/.var/app/",
	"/.dbus/", "/.pki/", "/.gvfs/", "/.config/pulse/", "/.config/dconf/",
	"/.config/systemd/", "/.config/ibus/", "/.config/autostart/",
	"/var/cache/", "/var/tmp/", "/tmp/.X11-unix/", "/tmp/.ICE-unix/",
	"/snap/", "/var/lib/snapd/", "/var/lib/docker/",
	"/var/lib/containerd/", "/var/lib/flatpak/", "/.flatpak/",

	// AI/geliştirici araçlarının iç durum dizinleri — sürekli yazılır, kullanıcı
	// verisi değil, sadece gürültü üretir (örn. Claude Code dosya geçmişi).
	"/.claude/file-history/", "/.claude/shell-snapshots/", "/.claude/statsig/",
	"/.claude/todos/", "/.claude/logs/", "/.claude/projects/", "/.claude/.credentials",
	"/.codeium/", "/.continue/", "/.aider", "/.copilot/", "/.ollama/",

	"/var/log/journal/", "/var/lib/systemd/", "/run/", "/proc/", "/sys/",

	"/var/lib/dlp-agent/", "/var/log/dlp-agent/", "/etc/dlp-agent/",
}

var defaultExcludeExtensions = map[string]bool{
	".swp": true, ".swo": true, ".swn": true, ".tmp": true, ".temp": true,
	".part": true, ".partial": true, ".crdownload": true, ".download": true,
	".pyc": true, ".pyo": true, ".class": true, ".o": true, ".so.cache": true,
	".lock": true, ".pid": true, ".bak": true, ".old": true, ".cache": true,
}

const debounceWindow = 30 * time.Second

// rescanInterval izlenen köklerin periyodik olarak yeniden taranma sıklığıdır.
// Başlangıçta var olmayan yollar (örn. USB takılınca oluşan /run/media/<user>)
// ve izlenen ağaç altında sonradan oluşan dizinler bu tur sayesinde yakalanır;
// böylece "yol yoksa çalışmıyor" durumu ortadan kalkar — yol yoksa atlanır,
// ortaya çıktığında bir sonraki turda otomatik izlemeye alınır.
const rescanInterval = 60 * time.Second

func NewFileMonitor(watchPaths, excludePaths []string, maxSizeMB int,
	eng *policy.Engine, rep *reporter.Reporter) (*FileMonitor, error) {

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}

	m := &FileMonitor{
		watchPaths:   watchPaths,
		excludePaths: excludePaths,
		maxSizeBytes: int64(maxSizeMB) * 1024 * 1024,
		engine:       eng,
		reporter:     rep,
		fd:           fd,
		wds:          make(map[int]string),
		watched:      make(map[string]int),
		stopCh:       make(chan struct{}),
		recentSeen:   make(map[string]time.Time),
	}

	go m.gcRecentLoop()

	// Var olmayan yol hata değildir: atlanır ve rescanLoop tarafından ortaya
	// çıktığında izlemeye alınır.
	for _, path := range watchPaths {
		m.addWatch(path)
	}

	return m, nil
}

func (m *FileMonitor) Start() {
	go m.readLoop()
	go m.rescanLoop()
	log.Info().Strs("paths", m.watchPaths).Msg("dosya izleme başlatıldı")
}

// rescanLoop yapılandırılan izleme köklerini periyodik olarak yeniden tarar.
// Yeni ortaya çıkan mount noktalarını ve dizinleri izlemeye ekler; var olmayan
// kökleri sessizce atlar (bir sonraki turda tekrar dener).
func (m *FileMonitor) rescanLoop() {
	ticker := time.NewTicker(rescanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			for _, path := range m.watchPaths {
				if _, err := os.Stat(path); err != nil {
					// Yol henüz yok (örn. USB takılı değil) — atla, sonra dene.
					continue
				}
				m.addWatch(path)
			}
		}
	}
}

func (m *FileMonitor) Stop() {
	close(m.stopCh)
	unix.Close(m.fd)
}

// addWatch verilen kökün altındaki tüm dizinleri (hariç tutulanlar hariç)
// inotify ile izlemeye alır. Zaten izlenen dizinleri atlar; bu sayede rescan
// turlarında tekrar tekrar çağrılması ucuzdur ve idempotenttir. Var olmayan
// kök sessizce atlanır (WalkDir kök hatasını yutar).
func (m *FileMonitor) addWatch(path string) {
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if m.isExcluded(p) {
			return filepath.SkipDir
		}

		m.watchMu.Lock()
		_, already := m.watched[p]
		m.watchMu.Unlock()
		if already {
			return nil
		}

		mask := uint32(unix.IN_CREATE | unix.IN_CLOSE_WRITE |
			unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_DELETE)

		wd, err := unix.InotifyAddWatch(m.fd, p, mask)
		if err != nil {
			return nil
		}
		m.watchMu.Lock()
		m.wds[wd] = p
		m.watched[p] = wd
		m.watchMu.Unlock()
		return nil
	})
}

// removeWatch bir watch descriptor'a ait kaydı temizler. inotify izlenen dizin
// silindiğinde IN_IGNORED gönderir; bu kayıtları temizlemek haritaların
// sınırsız büyümesini önler ve dizin yeniden oluşursa tekrar izlenmesine olanak
// tanır.
func (m *FileMonitor) removeWatch(wd int) {
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	if p, ok := m.wds[wd]; ok {
		delete(m.watched, p)
		delete(m.wds, wd)
	}
}

func (m *FileMonitor) pathForWD(wd int) (string, bool) {
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	p, ok := m.wds[wd]
	return p, ok
}

func (m *FileMonitor) readLoop() {
	buf := make([]byte, 4096)
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}

		n, err := unix.Read(m.fd, buf)
		if err != nil {
			if err == unix.EAGAIN {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return
		}

		offset := 0
		for offset < n {
			if offset+unix.SizeofInotifyEvent > n {
				break
			}

			wd := int32(buf[offset]) | int32(buf[offset+1])<<8 | int32(buf[offset+2])<<16 | int32(buf[offset+3])<<24
			mask := uint32(buf[offset+4]) | uint32(buf[offset+5])<<8 | uint32(buf[offset+6])<<16 | uint32(buf[offset+7])<<24
			nameLen := uint32(buf[offset+12]) | uint32(buf[offset+13])<<8 | uint32(buf[offset+14])<<16 | uint32(buf[offset+15])<<24

			var name string
			if nameLen > 0 && offset+unix.SizeofInotifyEvent+int(nameLen) <= n {
				nameBytes := buf[offset+unix.SizeofInotifyEvent : offset+unix.SizeofInotifyEvent+int(nameLen)]
				name = strings.TrimRight(string(nameBytes), "\x00")
			}
			offset += unix.SizeofInotifyEvent + int(nameLen)

			// İzleme kaldırıldığında (dizin silindi/taşındı) kaydı temizle.
			if mask&unix.IN_IGNORED != 0 {
				m.removeWatch(int(wd))
				continue
			}

			dirPath, ok := m.pathForWD(int(wd))
			if !ok {
				continue
			}

			fullPath := filepath.Join(dirPath, name)
			m.handleEvent(mask, fullPath)
		}
	}
}

func (m *FileMonitor) handleEvent(mask uint32, path string) {
	if m.isExcluded(path) || m.engine.IsExcluded(path, "") {
		return
	}

	// Yeni bir dizin oluştu/taşındıysa onu (ve alt ağacını) izlemeye ekle.
	// inotify özyinelemeli değildir; bu olmadan yeni alt dizinlerdeki dosyalar
	// ve sonradan bağlanan mount noktaları izlenmez.
	if mask&unix.IN_ISDIR != 0 && mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 {
		m.addWatch(path)
	}

	eventType := apitypes.EventFileAccess
	details := map[string]string{"path": path}

	switch {
	case mask&unix.IN_CREATE != 0:
		details["action"] = "create"
	case mask&unix.IN_CLOSE_WRITE != 0:

		if m.shouldDebounce(path) {
			return
		}
		details["action"] = "write"
		eventType = apitypes.EventFileTransfer

		m.scanFileContent(path, details)
		if info, err := os.Stat(path); err == nil {
			if info.Size() > m.maxSizeBytes {
				details["size"] = "large"
			}
		}
	case mask&unix.IN_MOVED_FROM != 0:
		details["action"] = "move_from"
		eventType = apitypes.EventFileTransfer
	case mask&unix.IN_MOVED_TO != 0:
		details["action"] = "move_to"
		eventType = apitypes.EventFileTransfer
	case mask&unix.IN_DELETE != 0:
		details["action"] = "delete"
	default:
		return
	}

	evalContent := path
	if c := details["_content"]; c != "" {
		evalContent = c
		delete(details, "_content")
	}
	action, _, rule := m.engine.Evaluate(eventType, evalContent)
	if rule == nil {
		// Politika kuralı eşleşmese bile korunan doküman kopyası kritik olaydır.
		if details["fingerprint_match"] == "" {
			return
		}
		m.reporter.Send(apitypes.Event{
			Type:      eventType,
			Severity:  apitypes.SeverityCritical,
			Details:   details,
			Timestamp: time.Now().UTC(),
		})
		return
	}
	enrichPolicyDetails(details, rule, action)
	notifyIfNeeded(action, rule, details)

	if action == apitypes.ActionBlock {
		enforceBlock(eventType, details)
	}

	// Justify: kullanıcıdan gerekçe iste ve sonucu ayrı bir olayla raporla.
	// Bu olay "gerekçe bekleniyor" durumuyla kaydedilir; nihai sonuç (verildi/
	// iptal/zaman aşımı) asenkron gelir.
	if action == apitypes.ActionJustify {
		requestJustification(eventType, rule, details)
	}

	severity := apitypes.SeverityInfo
	if action == apitypes.ActionAlert || action == apitypes.ActionBlock {
		severity = apitypes.SeverityCritical
	} else if eventType == apitypes.EventFileTransfer {
		severity = apitypes.SeverityWarning
	}

	m.reporter.Send(apitypes.Event{
		Type:      eventType,
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func (m *FileMonitor) scanFileContent(path string, details map[string]string) {
	content := extractTextFromFile(path)
	if content == "" {
		return
	}

	details["_content"] = content

	matches := ScanText(content)
	if len(matches) > 0 {
		types := make([]string, 0, len(matches))
		for _, match := range matches {
			types = append(types, match.Type)
		}
		details["match_types"] = strings.Join(uniqueStrings(types), ",")
		details["matched_value"] = matches[0].Value
		details["match_count"] = fmt.Sprintf("%d", len(matches))
	}

	if m.fpDB != nil && m.fpDB.Count() > 0 {
		if entry, sim := m.fpDB.MatchText(content); entry != nil {
			details["fingerprint_match"] = entry.Name
			details["fingerprint_category"] = entry.Category
			details["fingerprint_similarity"] = fmt.Sprintf("%d%%", sim)
			if details["match_types"] != "" {
				details["match_types"] += ",document_fingerprint"
			} else {
				details["match_types"] = "document_fingerprint"
			}
		}
	}
}

func extractTextFromFile(path string) string {
	ext := strings.ToLower(filepath.Ext(path))

	switch ext {
	case ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp":
		return extractOfficeText(path)
	case ".doc", ".xls", ".ppt":

		return extractBinaryStrings(path, 512*1024)
	case ".pdf":
		return extractPDFText(path)
	case ".rtf":
		return extractRTFText(path)
	case ".txt", ".csv", ".log", ".sql", ".json", ".xml",
		".html", ".htm", ".md", ".rst", ".yaml", ".yml",
		".ini", ".conf", ".cfg", ".properties", ".env",
		".py", ".js", ".ts", ".go", ".java", ".cs", ".rb",
		".sh", ".bash", ".zsh", ".ps1":
		return readPlainText(path, 128*1024)
	case "":

		return extractByMagic(path)
	default:

		return tryAsText(path, 64*1024)
	}
}

func extractOfficeText(path string) string {
	r, err := zip.OpenReader(path)
	if err != nil {
		return ""
	}
	defer r.Close()

	var sb strings.Builder
	for _, f := range r.File {
		if !isOfficeContentXML(f.Name) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, 256*1024))
		rc.Close()
		if readErr != nil || len(data) == 0 {
			continue
		}
		sb.WriteString(xmlToPlainText(data))
		sb.WriteByte(' ')
	}
	return sb.String()
}

func isOfficeContentXML(name string) bool {
	name = strings.ToLower(name)
	return name == "word/document.xml" ||
		name == "content.xml" ||
		name == "xl/sharedstrings.xml" ||
		strings.HasPrefix(name, "xl/worksheets/sheet") && strings.HasSuffix(name, ".xml") ||
		strings.HasPrefix(name, "ppt/slides/slide") && strings.HasSuffix(name, ".xml") ||
		name == "word/footnotes.xml" ||
		name == "word/endnotes.xml" ||
		name == "word/comments.xml"
}

func xmlToPlainText(data []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	var sb strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if cd, ok := tok.(xml.CharData); ok {
			text := strings.TrimSpace(string(cd))
			if text != "" {
				sb.WriteString(text)
				sb.WriteByte(' ')
			}
		}
	}
	return sb.String()
}

func extractPDFText(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	buf := make([]byte, 2*1024*1024)
	n, _ := f.Read(buf)
	if n < 4 {
		return ""
	}
	buf = buf[:n]

	if !bytes.HasPrefix(buf, []byte("%PDF")) {
		return ""
	}

	var sb strings.Builder
	i := 0
	for i < len(buf) {
		if buf[i] == '(' {

			i++
			start := i
			depth := 1
			for i < len(buf) && depth > 0 {
				if buf[i] == '\\' {
					i += 2
					continue
				}
				if buf[i] == '(' {
					depth++
				} else if buf[i] == ')' {
					depth--
				}
				i++
			}
			chunk := buf[start : i-1]
			for _, b := range chunk {
				if b >= 32 && b < 127 {
					sb.WriteByte(b)
				}
			}
			sb.WriteByte(' ')
		} else {
			i++
		}
	}

	result := sb.String()

	if len(strings.TrimSpace(result)) < 20 {
		return extractBinaryStrings(path, 2*1024*1024)
	}
	return result
}

func extractRTFText(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 5 {
		return ""
	}
	if !bytes.HasPrefix(data, []byte(`{\rtf`)) {
		return ""
	}
	if len(data) > 512*1024 {
		data = data[:512*1024]
	}

	var sb strings.Builder
	i := 0
	for i < len(data) {
		switch data[i] {
		case '\\':

			i++
			if i < len(data) && data[i] == '\'' {
				i += 3
			} else {
				for i < len(data) && (data[i] >= 'a' && data[i] <= 'z' || data[i] >= 'A' && data[i] <= 'Z') {
					i++
				}

				for i < len(data) && (data[i] >= '0' && data[i] <= '9' || data[i] == '-') {
					i++
				}
			}
		case '{', '}':
			i++
		default:
			if data[i] >= 32 && data[i] < 127 {
				sb.WriteByte(data[i])
			} else if data[i] == '\n' || data[i] == '\r' {
				sb.WriteByte(' ')
			}
			i++
		}
	}
	return sb.String()
}

func extractBinaryStrings(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	buf := make([]byte, maxBytes)
	n, _ := f.Read(buf)
	if n == 0 {
		return ""
	}
	buf = buf[:n]

	var sb strings.Builder
	runStart := -1
	for i, b := range buf {
		if b >= 32 && b < 127 {
			if runStart < 0 {
				runStart = i
			}
		} else {
			if runStart >= 0 && i-runStart >= 6 {
				sb.Write(buf[runStart:i])
				sb.WriteByte(' ')
			}
			runStart = -1
		}
	}
	if runStart >= 0 && len(buf)-runStart >= 6 {
		sb.Write(buf[runStart:])
	}
	return sb.String()
}

func readPlainText(path string, maxBytes int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	buf := make([]byte, maxBytes)
	n, err := f.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	buf = buf[:n]

	check := n
	if check > 512 {
		check = 512
	}
	for _, b := range buf[:check] {
		if b == 0 {
			return ""
		}
	}
	return string(buf)
}

func tryAsText(path string, maxBytes int) string {
	text := readPlainText(path, maxBytes)
	if text != "" {
		return text
	}

	return extractBinaryStrings(path, int64(maxBytes))
}

func extractByMagic(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	magic := make([]byte, 8)
	n, _ := f.Read(magic)
	f.Close()
	if n < 4 {
		return ""
	}

	switch {
	case bytes.HasPrefix(magic[:n], []byte("%PDF")):
		return extractPDFText(path)
	case bytes.HasPrefix(magic[:n], []byte("PK\x03\x04")):

		return extractOfficeText(path)
	case bytes.HasPrefix(magic[:n], []byte(`{\rtf`)):
		return extractRTFText(path)
	case magic[0] == 0xD0 && magic[1] == 0xCF && magic[2] == 0x11 && magic[3] == 0xE0:

		return extractBinaryStrings(path, 512*1024)
	default:

		return readPlainText(path, 64*1024)
	}
}

func (m *FileMonitor) isExcluded(path string) bool {

	// Geçici/kilit dosyaları ve gürültü uzantıları çıkarılabilir ortamda da
	// gürültüdür — her yerde atlanır (medya muafiyetinden önce değerlendirilir).
	ext := strings.ToLower(filepath.Ext(path))
	if defaultExcludeExtensions[ext] {
		return true
	}

	base := filepath.Base(path)
	if strings.HasPrefix(base, ".#") ||
		strings.HasPrefix(base, "#") ||
		strings.HasSuffix(base, "~") ||
		strings.HasPrefix(base, "~$") ||
		strings.HasPrefix(base, ".~lock.") ||
		strings.HasPrefix(base, ".goutputstream-") ||
		strings.HasPrefix(base, ".nfs") {
		return true
	}

	// Çıkarılabilir ortam (USB/harici disk) mount köklerini geniş varsayılan
	// hariç tutmalardan muaf tut. /run/media aksi halde hem "/run" hem "/run/"
	// kuralına takılır; oysa USB izleme DLP'nin çekirdek işlevidir.
	if isMediaPath(path) {
		return false
	}

	for _, exc := range m.excludePaths {
		if exc == "" {
			continue
		}
		if strings.HasPrefix(path, exc) {
			return true
		}
	}

	for _, sub := range defaultExcludeSubstrings {
		if strings.Contains(path, sub) {
			return true
		}
	}

	return false
}

// isMediaPath yolun bir çıkarılabilir ortam mount kökü ya da altında olup
// olmadığını söyler.
func isMediaPath(path string) bool {
	for _, root := range MediaMountRoots {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

func (m *FileMonitor) shouldDebounce(path string) bool {
	m.recentMu.Lock()
	defer m.recentMu.Unlock()
	now := time.Now()
	if last, ok := m.recentSeen[path]; ok && now.Sub(last) < debounceWindow {
		return true
	}
	m.recentSeen[path] = now
	return false
}

func (m *FileMonitor) gcRecentLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-debounceWindow)
			m.recentMu.Lock()
			for k, t := range m.recentSeen {
				if t.Before(cutoff) {
					delete(m.recentSeen, k)
				}
			}
			m.recentMu.Unlock()
		}
	}
}
