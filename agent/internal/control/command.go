package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/linuxdlp/agent/internal/audit"
	"github.com/linuxdlp/agent/internal/quarantine"
	"github.com/linuxdlp/agent/internal/updatesig"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

const ExitCodeShutdown = 10

// maxUpdateBinarySize indirilen güncelleme binary'si için üst sınır. Gerçek
// ajan binary'si ~10MB; 256MB tavan diskin dolmasını (ele geçirilmiş sunucu
// senaryosu) engellerken meşru sürümlere fazlasıyla alan bırakır.
const maxUpdateBinarySize int64 = 256 << 20

type CommandResult struct {
	CommandID string
	Command   string
	Success   bool
	Message   string
}

type Reporter interface {
	Send(event apitypes.Event)
}

type Handler struct {
	auditLog      *audit.Logger
	reporter      Reporter
	binaryPath    string
	serviceName   string
	caCertPath    string
	httpClient    *http.Client
	allowSelfExec bool
	requestExit   func(code int)
	replay        *replayGuard
	// allowedDownloadHost: update binary'si yalnızca bu host'tan indirilebilir
	// (yapılandırılmış sunucu). SSRF / saldırgan-kontrollü kaynak engellenir.
	allowedDownloadHost string
	// updateMu update() işlemini seri hale getirir. Komutlar ayrı goroutine'lerde
	// dağıtıldığından (bkz. Dispatch çağrısı), farklı command_id'li iki update
	// aynı geçici dosya/rename üzerinde yarışmamalıdır.
	updateMu sync.Mutex
}

type Options struct {
	BinaryPath  string
	ServiceName string
	CACertPath  string
	HTTPClient  *http.Client
	// ServerURL: update indirme host'unu sabitlemek (pinning) için kullanılır.
	ServerURL string

	RequestExit func(code int)
}

func New(auditLog *audit.Logger, reporter Reporter, opts Options) *Handler {
	if opts.BinaryPath == "" {
		opts.BinaryPath = "/usr/bin/dlp-agent"
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "dlp-agent.service"
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = http.DefaultClient
	}
	allowedHost := ""
	if opts.ServerURL != "" {
		if u, err := url.Parse(opts.ServerURL); err == nil {
			allowedHost = u.Host
		}
	}
	return &Handler{
		auditLog:            auditLog,
		reporter:            reporter,
		binaryPath:          opts.BinaryPath,
		serviceName:         opts.ServiceName,
		caCertPath:          opts.CACertPath,
		httpClient:          opts.HTTPClient,
		allowSelfExec:       true,
		requestExit:         opts.RequestExit,
		replay:              newReplayGuard(),
		allowedDownloadHost: allowedHost,
	}
}

// highImpact: bu komutlar için replay/tazelik koruması zorunludur (command_id
// + issued_at olmadan reddedilir). update kod çalıştırdığı için en kritiktir.
func highImpact(c apitypes.AgentCommandType) bool {
	switch c {
	case apitypes.CmdUpdate, apitypes.CmdShutdown, apitypes.CmdRestart,
		apitypes.CmdQuarantineRestore, apitypes.CmdQuarantineDelete:
		return true
	default:
		return false
	}
}

func (h *Handler) Dispatch(cmd apitypes.AgentCommand) {
	log.Info().
		Str("command", string(cmd.Command)).
		Str("command_id", cmd.CommandID).
		Msg("agent komutu alındı")

	h.auditLog.Info("agent komutu alındı", map[string]string{
		"command":    string(cmd.Command),
		"command_id": cmd.CommandID,
	})

	// Replay / tazelik / hız sınırı kontrolü — yürütmeden önce.
	if err := h.replay.admit(cmd, highImpact(cmd.Command)); err != nil {
		log.Warn().
			Str("command", string(cmd.Command)).
			Str("command_id", cmd.CommandID).
			Err(err).
			Msg("agent komutu reddedildi")
		h.auditLog.Warn("agent komutu reddedildi", map[string]string{
			"command":    string(cmd.Command),
			"command_id": cmd.CommandID,
			"reason":     err.Error(),
		})
		h.reportResult(CommandResult{
			CommandID: cmd.CommandID,
			Command:   string(cmd.Command),
			Success:   false,
			Message:   "reddedildi: " + err.Error(),
		})
		return
	}
	if cmd.CommandID == "" || cmd.IssuedAt.IsZero() {
		log.Warn().
			Str("command", string(cmd.Command)).
			Msg("komut replay koruması olmadan işleniyor (command_id/issued_at eksik) — sunucu tarafını güncelleyin")
	}

	var result CommandResult
	result.CommandID = cmd.CommandID
	result.Command = string(cmd.Command)

	switch cmd.Command {
	case apitypes.CmdRestart:
		err := h.restart()
		result.Success = err == nil
		if err != nil {
			result.Message = err.Error()
		} else {
			result.Message = "restart komutu başlatıldı"
		}

	case apitypes.CmdReloadConfig:
		err := h.reload()
		result.Success = err == nil
		if err != nil {
			result.Message = err.Error()
		} else {
			result.Message = "yapılandırma yeniden yüklendi"
		}

	case apitypes.CmdUpdate:
		err := h.update(cmd.DownloadURL, cmd.ExpectedSHA, cmd.TargetVer, cmd.Signature)
		result.Success = err == nil
		if err != nil {
			result.Message = err.Error()
		} else {
			result.Message = "güncelleme başarılı, yeniden başlatılıyor"
		}

	case apitypes.CmdShutdown:
		err := h.shutdown()
		result.Success = err == nil
		if err != nil {
			result.Message = err.Error()
		} else {
			result.Message = "agent durduruluyor"
		}

	case apitypes.CmdReportHealth:

		result.Success = true
		result.Message = "health raporu istendi"

	case apitypes.CmdQuarantineList:
		items, err := quarantine.List()
		result.Success = err == nil
		if err != nil {
			result.Message = err.Error()
		} else {
			// Listeyi JSON olarak sonuç mesajında döndür (panel okur).
			b, _ := json.Marshal(items)
			result.Message = string(b)
		}

	case apitypes.CmdQuarantineRestore:
		err := quarantine.Restore(cmd.Target)
		result.Success = err == nil
		if err != nil {
			result.Message = err.Error()
		} else {
			result.Message = "karantinadan geri alındı: " + cmd.Target
			h.auditLog.Warn("karantinadan geri alındı", map[string]string{
				"stored": cmd.Target, "command_id": cmd.CommandID,
			})
		}

	case apitypes.CmdQuarantineDelete:
		err := quarantine.Delete(cmd.Target)
		result.Success = err == nil
		if err != nil {
			result.Message = err.Error()
		} else {
			result.Message = "karantina dosyası kalıcı silindi: " + cmd.Target
			h.auditLog.Warn("karantina dosyası silindi", map[string]string{
				"stored": cmd.Target, "command_id": cmd.CommandID,
			})
		}

	default:
		result.Success = false
		result.Message = "bilinmeyen komut: " + string(cmd.Command)
	}

	h.reportResult(result)
}

func (h *Handler) reportResult(r CommandResult) {
	severity := apitypes.SeverityInfo
	if !r.Success {
		severity = apitypes.SeverityWarning
	}
	h.reporter.Send(apitypes.Event{
		Type:     "agent_command_result",
		Severity: severity,
		Details: map[string]string{
			"command":    r.Command,
			"command_id": r.CommandID,
			"success":    fmt.Sprintf("%t", r.Success),
			"message":    r.Message,
		},
		Timestamp: time.Now().UTC(),
	})
}

func (h *Handler) restart() error {
	h.exitAfterReport(0)
	return nil
}

func (h *Handler) reload() error {
	return syscall.Kill(os.Getpid(), syscall.SIGHUP)
}

func (h *Handler) shutdown() error {
	h.exitAfterReport(ExitCodeShutdown)
	return nil
}

func (h *Handler) exitAfterReport(code int) {
	go func() {

		time.Sleep(800 * time.Millisecond)
		if h.requestExit != nil {
			h.requestExit(code)
			return
		}

		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}()
}

func (h *Handler) update(downloadURL, expectedSHA, targetVer, signature string) error {
	// Eşzamanlı update'leri seri hale getir: aynı geçici dosya/rename üzerinde
	// yarış olmasın.
	h.updateMu.Lock()
	defer h.updateMu.Unlock()

	if downloadURL == "" {
		return errors.New("download_url boş")
	}
	if expectedSHA == "" {
		return errors.New("expected_sha256 boş — güvenlik nedeniyle reddedildi")
	}
	if signature == "" {
		return errors.New("signature boş — imzasız güncelleme reddedildi")
	}

	// 1) İMZA: gömülü release public key ile (sürüm + beklenen SHA) doğrula.
	// Sunucu/kontrol kanalı ele geçirilse bile geçerli imza üretilemediği için
	// keyfi binary yüklenemez. Geçersizse İNDİRME bile yapılmaz.
	if err := updatesig.Verify(targetVer, expectedSHA, signature); err != nil {
		return fmt.Errorf("imza doğrulama başarısız: %w", err)
	}

	// 2) HOST PINNING: binary yalnızca yapılandırılmış sunucudan, https ile.
	if err := h.checkDownloadHost(downloadURL); err != nil {
		return err
	}

	tmpFile := filepath.Join(filepath.Dir(h.binaryPath), ".dlp-agent.new")

	resp, err := h.httpClient.Get(downloadURL)
	if err != nil {
		return fmt.Errorf("indirme hatası: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("indirme başarısız: HTTP %d", resp.StatusCode)
	}

	out, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return fmt.Errorf("geçici dosya oluşturulamadı: %w", err)
	}

	hasher := sha256.New()
	mw := io.MultiWriter(out, hasher)
	// İndirme boyutu tavanı: imza/SHA bütünlüğü korusa da, ele geçirilmiş bir
	// sunucu SHA kontrolüne varılmadan diski doldurabilir. Ajan binary'si ~10MB;
	// tavan fazlasıyla yüksek. Aşılırsa SHA uyuşmaz ve güncelleme reddedilir.
	limited := io.LimitReader(resp.Body, maxUpdateBinarySize+1)
	written, err := io.Copy(mw, limited)
	if err != nil {
		out.Close()
		os.Remove(tmpFile)
		return fmt.Errorf("yazma hatası: %w", err)
	}
	out.Close()
	if written > maxUpdateBinarySize {
		os.Remove(tmpFile)
		return fmt.Errorf("güncelleme binary'si boyut sınırını aşıyor (%d bayt)", maxUpdateBinarySize)
	}

	got := hex.EncodeToString(hasher.Sum(nil))
	if got != expectedSHA {
		os.Remove(tmpFile)
		return fmt.Errorf("SHA-256 uyuşmazlığı: beklenen=%s alınan=%s", expectedSHA, got)
	}

	backup := h.binaryPath + ".bak"
	if err := os.Rename(h.binaryPath, backup); err != nil {
		os.Remove(tmpFile)
		return fmt.Errorf("yedekleme başarısız: %w", err)
	}

	if err := os.Rename(tmpFile, h.binaryPath); err != nil {

		_ = os.Rename(backup, h.binaryPath)
		return fmt.Errorf("binary değiştirme başarısız: %w", err)
	}

	h.auditLog.Info("agent güncellendi", map[string]string{
		"target_version": targetVer,
		"sha256":         got,
	})

	return h.restart()
}

// checkDownloadHost update binary'sinin yalnızca https ile ve yapılandırılmış
// sunucu host'undan indirilmesini sağlar. mTLS zaten CA dışı sertifikaları
// engeller; bu kontrol ek olarak aynı CA'dan sertifikası olan başka bir host'a
// yönlendirmeyi (saldırgan-kontrollü kaynak) de kapatır.
func (h *Handler) checkDownloadHost(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("download_url ayrıştırılamadı: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("download_url https olmalı (şema: %q)", u.Scheme)
	}
	if h.allowedDownloadHost != "" && u.Host != h.allowedDownloadHost {
		return fmt.Errorf("download_url host'u beklenenle uyuşmuyor: %q (beklenen %q)",
			u.Host, h.allowedDownloadHost)
	}
	return nil
}
