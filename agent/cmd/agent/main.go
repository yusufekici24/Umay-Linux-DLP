package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/linuxdlp/agent/internal/audit"
	agentconfig "github.com/linuxdlp/agent/internal/config"
	"github.com/linuxdlp/agent/internal/control"
	"github.com/linuxdlp/agent/internal/controlsig"
	"github.com/linuxdlp/agent/internal/crypto"
	agentEnroll "github.com/linuxdlp/agent/internal/enroll"
	"github.com/linuxdlp/agent/internal/health"
	"github.com/linuxdlp/agent/internal/monitor"
	"github.com/linuxdlp/agent/internal/netutil"
	"github.com/linuxdlp/agent/internal/perf"
	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/quarantine"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/internal/usernotify"
	"github.com/linuxdlp/agent/internal/version"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type monitorRegistry struct {
	mu      sync.RWMutex
	entries map[string]string
}

func newMonitorRegistry() *monitorRegistry {
	return &monitorRegistry{entries: make(map[string]string)}
}

func (r *monitorRegistry) set(name, status string) {
	r.mu.Lock()
	r.entries[name] = status
	r.mu.Unlock()
}

func (r *monitorRegistry) snapshot() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]string, len(r.entries))
	for k, v := range r.entries {
		out[k] = v
	}
	return out
}

var agentVersion = version.String()

// maxServerMessageBytes sunucudan alınan tek bir mesajın/yanıtın (WS politika
// stream'i ve policies/active yanıtı) üst sınırıdır. Ele geçirilmiş/sahte bir
// sunucunun sınırsız veriyle ajan belleğini tüketmesini engeller; politika +
// gömülü parmak izleri için fazlasıyla geniştir.
const maxServerMessageBytes = 16 << 20 // 16 MiB

func main() {
	os.Exit(realMain())
}

func realMain() int {
	configPath := flag.String("config", "/etc/dlp-agent/config.yaml", "yapılandırma dosyası")
	notifyDaemon := flag.Bool("notify-daemon", false, "kullanıcı oturumunda masaüstü bildirim göstericisini çalıştır (autostart)")
	notifyTest := flag.Bool("notify-test", false, "tek bir test bildirimi göster ve çık (oturum + teslim doğrulaması)")
	enrollFlag := flag.Bool("enroll", false, "sunucuya kayıt ol ve sertifika al, ardından çık")
	enrollURL := flag.String("enroll-url", "", "enrollment sunucu URL (örn. https://10.0.0.1:9443)")
	enrollToken := flag.String("token", "", "enrollment token")
	caPath := flag.String("ca", "/etc/dlp-agent/certs/ca.crt", "CA sertifikası yolu (--insecure ile geçersiz kılınır)")
	certsDir := flag.String("certs-dir", "/etc/dlp-agent/certs", "sertifika çıktı dizini")
	agentURL := flag.String("agent-url", "", "agent mTLS URL (örn. https://10.0.0.1:8443)")
	enrollInsecure := flag.Bool("insecure", false, "enrollment sırasında TLS doğrulamasını atla (yalnızca test ortamı)")
	versionFlag := flag.Bool("version", false, "sürümü yazdır ve çık (dlp-agent-updater kullanır)")
	flag.Parse()
	if *versionFlag {
		fmt.Println(agentVersion)
		return 0
	}

	if *notifyTest {
		// Kullanıcı oturumunda elle çalıştırılır: bildirim hattını doğrular.
		return usernotify.RunTest()
	}

	if *notifyDaemon {
		// Kullanıcı oturumunda (autostart .desktop / systemd --user ile) çalışır;
		// sistem ajanının /run/dlp-agent/ipc.sock üzerinden yalnızca bu kullanıcının uyarılarını
		// masaüstünde gösterir. Konsol çıktısını sade tut, oturumda journald yok.
		log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
		return usernotify.RunDaemon()
	}

	if *enrollFlag {
		if *enrollURL == "" || *enrollToken == "" || *agentURL == "" {
			log.Fatal().Msg("--enroll için --enroll-url, --token ve --agent-url zorunlu")
		}
		if *enrollInsecure {
			log.Warn().Msg("--insecure aktif: enrollment TLS doğrulaması devre dışı (yalnızca test ortamı)")
		}
		if err := agentEnroll.Run(*enrollURL, *enrollToken, *caPath, *certsDir, *agentURL, *configPath, *enrollInsecure); err != nil {
			log.Fatal().Err(err).Msg("enrollment başarısız")
		}
		log.Info().Str("config", *configPath).Msg("enrollment tamamlandı, config yazıldı")
		return 0
	}

	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout})
	log.Info().Str("version", version.Full()).Msg("LinuxDLP Agent başlatılıyor")

	cfg, err := agentconfig.Load(*configPath)
	if err != nil {
		log.Fatal().Err(err).Str("config", *configPath).Msg("yapılandırma yüklenemedi")
	}

	for _, dir := range []string{cfg.Agent.DataDir, cfg.Agent.LogDir} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			log.Fatal().Err(err).Str("dir", dir).Msg("dizin oluşturulamadı")
		}
	}

	auditLog, err := audit.New(filepath.Join(cfg.Agent.LogDir, "audit.log"))
	if err != nil {
		log.Fatal().Err(err).Msg("audit log başlatılamadı")
	}
	defer auditLog.Close()
	auditLog.Info("agent başlatıldı", map[string]string{
		"version": agentVersion,
		"config":  *configPath,
	})

	perfCtrl := perf.New(perf.DefaultThrottleConfig())
	perfCtrl.Start()
	defer perfCtrl.Stop()

	features := policy.DefaultFeatureFlags()
	// Bayrakları diske kalıcılaştır: yeniden başlatmada sunucuya ulaşılamazsa
	// son bilinen ayar kullanılır (derleme varsayılanına dönülmez).
	features.SetPersistPath(filepath.Join(cfg.Agent.DataDir, "features.json"))

	httpClient, err := crypto.NewMTLSClient(
		cfg.TLS.CACertPath, cfg.TLS.CertPath, cfg.TLS.KeyPath,
	)
	if err != nil {
		log.Fatal().Err(err).Msg("mTLS istemcisi oluşturulamadı")
	}

	// Kayıt başarısız olsa bile (çevrimdışı açılış) izleme başlar: son bilinen
	// kimlik ve diskteki politika kullanılır, kayıt arka planda yeniden denenir.
	agentID, registered := initialRegister(
		func() (string, error) { return register(httpClient, cfg) }, cfg.Agent.DataDir)
	if registered {
		log.Info().Str("agent_id", agentID).Msg("sunucuya kayıt başarılı")
		auditLog.Info("sunucuya kayıt başarılı", map[string]string{"agent_id": agentID})
	} else {
		log.Warn().Msg("sunucuya kayıt başarısız, son bilinen politika ile çevrimdışı başlatılıyor; kayıt arka planda yeniden denenecek")
		auditLog.Info("sunucuya kayıt başarısız, çevrimdışı başlatıldı", nil)
	}

	policyCache := filepath.Join(cfg.Agent.DataDir, "policy.json")
	// Cache, ajanın mTLS özel anahtarından türetilen anahtarla AES-256-GCM şifrelenir.
	policyEngine := policy.New(policyCache, cfg.TLS.KeyPath)

	ctl = &controlState{
		gate: &controlsig.PolicyGate{
			Pin:       controlsig.Pin{Path: filepath.Join(cfg.Agent.DataDir, "control_pub.pem")},
			StatePath: filepath.Join(cfg.Agent.DataDir, "policy_state.json"),
		},
		audit:        auditLog,
		minRules:     cfg.Policy.MinRules,
		baselineFile: cfg.Policy.BaselineFile,
	}

	fingerprintDB := monitor.NewFingerprintDB(filepath.Join(cfg.Agent.DataDir, "fingerprints.json"))

	if registered {
		if err := fetchPolicy(httpClient, cfg.Server.URL, agentID, policyEngine, features, fingerprintDB); err != nil {
			log.Warn().Err(err).Msg("başlangıç politikası sunucudan alınamadı, son bilinen ayar kullanılıyor")
		}
	}

	rep := reporter.New(cfg.Server.URL, agentID, httpClient, reporter.Config{
		BatchSize:    cfg.Reporter.BatchSize,
		FlushSeconds: cfg.Reporter.FlushSeconds,
		MaxQueueSize: cfg.Reporter.MaxQueueSize,
		BufferDir:    filepath.Join(cfg.Agent.DataDir, "buffer"),
		BufferMaxMB:  cfg.Reporter.BufferMaxMB,
	})
	rep.Start()
	defer rep.Stop()

	// Justify (gerekçe) sonuç olaylarının gönderileceği reporter.
	monitor.SetJustifyReporter(rep)

	ocrScanner := monitor.NewOCRScanner(policyEngine, rep)
	if !ocrScanner.IsAvailable() {
		log.Warn().Msg("tesseract-ocr bulunamadı, OCR devre dışı")
	}

	monReg := newMonitorRegistry()
	startMonitors(cfg, policyEngine, rep, features, perfCtrl, ocrScanner, fingerprintDB, monReg)

	// Karantina otomatik temizleme: süresi dolan dosyaları periyodik siler.
	quarantine.StartGC(cfg.Monitor.QuarantineRetentionDays, int64(cfg.Monitor.QuarantineWarnMB)<<20)

	exitCh := make(chan int, 1)
	requestExit := func(code int) {
		select {
		case exitCh <- code:
		default:
		}
	}

	// currentID kayıt sonrası güncellenir; komut imzası hedef ajanı buna göre denetler,
	// SIGHUP politika yenilemesi de okur.
	var currentID atomic.Value
	currentID.Store(agentID)

	cmdHandler := control.New(auditLog, rep, control.Options{
		DataDir:     cfg.Agent.DataDir,
		AgentID:     func() string { id, _ := currentID.Load().(string); return id },
		CACertPath:  cfg.TLS.CACertPath,
		HTTPClient:  httpClient,
		ServerURL:   cfg.Server.URL,
		RequestExit: requestExit,
	})
	// dlp-agent-update yardımcısının önceki güncelleme sonucunu raporla.
	cmdHandler.ReportUpdateResult()
	ctl.reporter = rep

	// Ağ durumu değiştiğinde (kablo/Wi-Fi/VPN/IP) sunucuya yeniden bağlanmayı
	// hemen tetikle — sürekli deneme yerine olay-tabanlı.
	netKick := make(chan struct{}, 1)
	if stopWatch, werr := netutil.WatchNetworkChanges(func() {
		select {
		case netKick <- struct{}{}:
		default:
		}
		rep.Kick()
	}); werr != nil {
		log.Warn().Err(werr).Msg("ağ değişim dinleyicisi başlatılamadı (netlink), yalnızca zamanlayıcı kullanılacak")
	} else {
		defer stopWatch()
	}

	startRemote := func(id string) {
		go connectPolicyStream(cfg, httpClient, id, policyEngine, features, rep, fingerprintDB, cmdHandler)
		go heartbeatLoop(httpClient, cfg.Server.URL, id, policyEngine, rep, monReg, ocrScanner, cfg.Agent.DataDir, netKick, auditLog)
	}
	if registered {
		startRemote(agentID)
	} else {
		go func() {
			id := retryRegister(func() (string, error) { return register(httpClient, cfg) },
				netutil.NewBackoff(15*time.Second, 15*time.Minute).Next, time.Sleep, cfg.Agent.DataDir)
			currentID.Store(id)
			log.Info().Str("agent_id", id).Msg("sunucuya kayıt başarılı (arka plan), normal akışa geçildi")
			auditLog.Info("sunucuya kayıt başarılı", map[string]string{"agent_id": id})
			if err := fetchPolicy(httpClient, cfg.Server.URL, id, policyEngine, features, fingerprintDB); err != nil {
				log.Warn().Err(err).Msg("politika sunucudan alınamadı")
			}
			startRemote(id)
		}()
	}
	go startHealthServer(cfg.Agent.HealthAddr, agentID, policyEngine, rep, monReg, ocrScanner, cfg.Agent.DataDir, auditLog)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	// SIGHUP (reload_config komutu): süreç sonlanmaz.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	curCfg := &atomic.Pointer[agentconfig.Config]{}
	curCfg.Store(cfg)

	exitCode := 0
wait:
	for {
		select {
		case <-hup:
			reloadConfig(*configPath, curCfg)
			if id, _ := currentID.Load().(string); id != "" {
				if err := fetchPolicy(httpClient, cfg.Server.URL, id, policyEngine, features, fingerprintDB); err != nil {
					log.Warn().Err(err).Msg("SIGHUP: politika yenilenemedi, mevcut politika korunuyor")
				}
			}
		case <-quit:
			log.Info().Msg("sinyal alındı, agent kapatılıyor...")
			break wait
		case code := <-exitCh:
			exitCode = code
			log.Info().Int("exit_code", code).Msg("uzaktan komutla agent kapatılıyor...")
			break wait
		}
	}

	auditLog.Info("agent kapatıldı", map[string]string{"exit_code": fmt.Sprintf("%d", exitCode)})

	return exitCode
}

const agentIDFile = "agent_id"

// initialRegister kaydı bir kez dener. Başarısızsa diskteki son bilinen kimliği
// (yoksa "") döndürür ve registered=false verir; asla süreci sonlandırmaz.
func initialRegister(reg func() (string, error), dataDir string) (id string, registered bool) {
	id, err := reg()
	if err == nil && id != "" {
		_ = os.WriteFile(filepath.Join(dataDir, agentIDFile), []byte(id), 0600)
		return id, true
	}
	if err != nil {
		log.Warn().Err(err).Msg("kayıt hatası")
	}
	b, _ := os.ReadFile(filepath.Join(dataDir, agentIDFile))
	return strings.TrimSpace(string(b)), false
}

// retryRegister kayıt başarılı olana kadar backoff ile yeniden dener.
func retryRegister(reg func() (string, error), next func() time.Duration, sleep func(time.Duration), dataDir string) string {
	for {
		sleep(next())
		if id, ok := initialRegister(reg, dataDir); ok {
			return id
		}
	}
}

// reloadConfig config'i yeniden yükler; geçersizse eskisiyle devam eder.
// shortcut: izleyiciler başlangıç config'iyle çalışır, yeni değerler yeniden
// başlatmada devreye girer; canlı uygulama gerekirse tüketicilere taşınmalı.
func reloadConfig(path string, cur *atomic.Pointer[agentconfig.Config]) bool {
	c, err := agentconfig.Load(path)
	if err != nil {
		log.Error().Err(err).Msg("SIGHUP: config geçersiz, eski yapılandırma ile devam ediliyor")
		return false
	}
	cur.Store(c)
	log.Info().Msg("SIGHUP: config yeniden yüklendi")
	return true
}

// mergePaths base listesine extra yollarını (zaten yoksa) ekler; sıra korunur.
func mergePaths(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, p := range base {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range extra {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func startMonitors(
	cfg *agentconfig.Config,
	eng *policy.Engine,
	rep *reporter.Reporter,
	features *policy.FeatureFlags,
	perfCtrl *perf.Controller,
	ocr *monitor.OCRScanner,
	fpDB *monitor.FingerprintDB,
	reg *monitorRegistry,
) {
	if features.FileMonitoring() {
		// Çıkarılabilir ortam (USB/harici disk) mount köklerini her zaman izle;
		// yapılandırma bunları atlasa bile USB veri sızıntısı izlemesi çalışır.
		// FileMonitor bu kökleri periyodik yeniden tarar, dolayısıyla ajan
		// başladığında henüz bağlı olmayan cihazlar da sonradan yakalanır.
		watchPaths := mergePaths(cfg.Monitor.WatchPaths, monitor.MediaMountRoots)
		fm, err := monitor.NewFileMonitor(
			watchPaths,
			cfg.Monitor.ExcludePaths,
			cfg.Monitor.MaxFileSizeMB,
			eng, rep,
		)
		if err != nil {
			log.Error().Err(err).Msg("dosya izleme başlatılamadı")
			reg.set("file", "error")
		} else {
			fm.WithFingerprints(fpDB)
			fm.Start()
			reg.set("file", "ok")
		}
	} else {
		reg.set("file", "disabled")
	}

	if features.USBMonitoring() {
		um, err := monitor.NewUSBMonitor(eng, rep)
		if err != nil {
			log.Error().Err(err).Msg("USB izleme başlatılamadı")
			reg.set("usb", "error")
		} else {
			um.Start()
			reg.set("usb", "ok")
		}
		// USB ortamına yazma engeli (fanotify); yalnızca politika usb_write=block iken etkin.
		if fb, err := monitor.NewFanotifyBlocker(eng); err != nil {
			log.Warn().Err(err).Msg("fanotify yazma engeli kullanılamıyor (CAP_SYS_ADMIN/çekirdek?)")
		} else {
			fb.Start()
		}
	} else {
		reg.set("usb", "disabled")
	}

	if features.NetworkMonitoring() {
		nm := monitor.NewNetworkMonitor(eng, rep)
		nm.Start()
		reg.set("network", "ok")
	} else {
		reg.set("network", "disabled")
	}

	if features.CUPSMonitoring() {
		cm := monitor.NewCUPSMonitorWithOCR(eng, rep, ocr)
		cm.Start()
		reg.set("print", "ok")
	} else {
		reg.set("print", "disabled")
	}

	if features.ClipboardMonitoring() {
		clipMon := monitor.NewClipboardMonitor(eng, rep, ocr)
		clipMon.Start()
		reg.set("clipboard", "ok")
	} else {
		reg.set("clipboard", "disabled")
	}

	// Yerel IPC (bildirim/gerekçe/pano) — pano işleyicisi kaydedildikten SONRA
	// açılır ki daemon'lara pano okuması istendiği bildirilsin.
	if err := monitor.StartLocalIPC(); err != nil {
		log.Error().Err(err).Msg("yerel IPC soketi açılamadı: masaüstü bildirimi, gerekçe ve pano denetimi çalışmaz")
	}

	if features.ProcessMonitoring() {
		pm := monitor.NewProcessMonitor(eng, rep)
		pm.Start()
		reg.set("process", "ok")
	} else {
		reg.set("process", "disabled")
	}

	if features.EmailMonitoring() {
		em := monitor.NewEmailMonitor(eng, rep)
		em.Start()
		reg.set("email", "ok")
	} else {
		reg.set("email", "disabled")
	}

	// Komut denetçisi (netlink). Soketi her zaman açarız; gerçek loglama
	// CommandAuditing feature flag'ine bağlıdır (sunucudan runtime aç/kapa).
	// Böylece flag sonradan açılırsa yeniden başlatma gerekmez.
	if cmdMon, err := monitor.NewCommandMonitor(rep, features); err != nil {
		log.Warn().Err(err).Msg("komut denetçisi başlatılamadı (CAP_NET_ADMIN gerekli olabilir)")
		reg.set("command", "error")
	} else {
		cmdMon.Start()
		if features.CommandAuditing() {
			reg.set("command", "ok")
		} else {
			reg.set("command", "standby")
		}
	}

	_ = fpDB
	_ = perfCtrl
}

func connectPolicyStream(
	cfg *agentconfig.Config,
	client *http.Client,
	agentID string,
	eng *policy.Engine,
	features *policy.FeatureFlags,
	rep *reporter.Reporter,
	fpDB *monitor.FingerprintDB,
	cmdHandler *control.Handler,
) {
	tlsCfg, err := crypto.NewMTLSTLSConfig(
		cfg.TLS.CACertPath, cfg.TLS.CertPath, cfg.TLS.KeyPath,
	)
	if err != nil {
		log.Error().Err(err).Msg("WebSocket TLS yapılandırması oluşturulamadı")
		return
	}

	wsURL := "wss" + cfg.Server.URL[5:] + "/api/v1/policies/stream"
	dialer := websocket.Dialer{TLSClientConfig: tlsCfg}

	backoff := netutil.NewBackoff(15*time.Second, 15*time.Minute)

	for {
		conn, _, err := dialer.Dial(wsURL, nil)
		if err != nil {
			wait := backoff.Next()
			log.Warn().Err(err).Dur("retry_in", wait).
				Msg("politika stream bağlantısı kurulamadı, daha sonra yeniden denenecek")
			time.Sleep(wait)
			continue
		}

		backoff.Reset()
		// WS mesaj boyutu tavanı: ele geçirilmiş/sahte bir sunucunun devasa bir
		// mesajla ajanı bellek tüketimine sürüklemesini engeller. Sınırı aşan
		// mesaj bağlantıyı düşürür (yeniden bağlanılır).
		conn.SetReadLimit(maxServerMessageBytes)
		log.Info().Msg("politika stream bağlantısı kuruldu")
		readPolicyStream(conn, client, cfg.Server.URL, agentID, eng, features, fpDB, cmdHandler)
		conn.Close()
		time.Sleep(5 * time.Second)
	}
}

func readPolicyStream(
	conn *websocket.Conn,
	client *http.Client,
	serverURL string,
	agentID string,
	eng *policy.Engine,
	features *policy.FeatureFlags,
	fpDB *monitor.FingerprintDB,
	cmdHandler *control.Handler,
) {
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			log.Warn().Err(err).Msg("politika stream bağlantısı kesildi")
			return
		}

		var msg struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}

		switch msg.Type {
		case "policy_invalidate":

			if err := fetchPolicy(client, serverURL, agentID, eng, features, fpDB); err != nil {
				log.Warn().Err(err).Msg("politika yenileme başarısız")
			}
		case "policy_update", "feature_flags_update", "fingerprint_sync":
			// Bu mesajlar imzasızdır; içerikleri ASLA uygulanmaz (O12). Yalnızca
			// imzalı politika zarfını (GET /policies/active) yeniden çekme
			// tetikleyicisidir; bayraklar ve parmak izleri o zarfın içindedir.
			if err := fetchPolicy(client, serverURL, agentID, eng, features, fpDB); err != nil {
				log.Warn().Err(err).Str("type", msg.Type).Msg("politika yenileme başarısız")
			}
		case "agent_command":

			var cmd apitypes.AgentCommand
			if err := json.Unmarshal(data, &cmd); err == nil {

				go cmdHandler.Dispatch(cmd)
			}
		}
	}
}

func readMachineID() string {
	data, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func register(client *http.Client, cfg *agentconfig.Config) (string, error) {
	hostname, _ := os.Hostname()
	body, _ := json.Marshal(apitypes.RegisterRequest{
		Hostname:     hostname,
		OSVersion:    runtime.GOOS + "/" + runtime.GOARCH,
		AgentVersion: agentVersion,
		HardwareID:   readMachineID(),
	})

	resp, err := client.Post(
		cfg.Server.URL+"/api/v1/agents/register",
		"application/json",
		bytes.NewReader(body),
	)
	if err != nil {
		return "", fmt.Errorf("kayıt isteği gönderilemedi: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sunucu kayıt reddetti: %d", resp.StatusCode)
	}

	var result apitypes.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	return result.AgentID, nil
}

// fingerprintEntries apitypes DTO'larını monitor tipine çevirir.
func fingerprintEntries(in []apitypes.FingerprintEntry) []monitor.FingerprintEntry {
	out := make([]monitor.FingerprintEntry, 0, len(in))
	for _, e := range in {
		out = append(out, monitor.FingerprintEntry{
			Hash:        e.Hash,
			Name:        e.Name,
			Category:    e.Category,
			ChunkHashes: e.ChunkHashes,
		})
	}
	return out
}

// controlState imzalı politika kabulü için süreç-geneli durum (O12).
type controlState struct {
	gate         *controlsig.PolicyGate
	audit        *audit.Logger
	reporter     *reporter.Reporter // açılışta henüz yok olabilir (yalnızca audit)
	minRules     int
	baselineFile string
}

// ctl run() başında kurulur; fetchPolicy'nin çağıranları değişmesin diye global.
var ctl *controlState

func (c *controlState) event(typ string, sev apitypes.Severity, details map[string]string) {
	c.audit.Warn(typ, details)
	if c.reporter != nil {
		c.reporter.Send(apitypes.Event{Type: apitypes.EventType(typ), Severity: sev, Details: details, Timestamp: time.Now().UTC()})
	}
}

// openPolicy zarfı doğrular (imza, pin, hedef ajan, sürüm monotonluğu), politikayı
// çözer ve yerel tabanı uygular. Hata halinde mevcut politika korunur.
func (c *controlState) openPolicy(body []byte, agentID string) (apitypes.Policy, error) {
	var p apitypes.Policy
	var env controlsig.PolicyEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		c.event("policy_rejected", apitypes.SeverityWarning, map[string]string{"reason": "zarf ayrıştırılamadı"})
		return p, fmt.Errorf("politika zarfı ayrıştırılamadı: %w", err)
	}
	payload, pinnedNow, err := c.gate.Open(env, agentID)
	if err != nil {
		c.event("policy_rejected", apitypes.SeverityCritical, map[string]string{"reason": err.Error()})
		return p, fmt.Errorf("politika reddedildi: %w", err)
	}
	if pinnedNow {
		log.Warn().Msg("sunucu kontrol imza anahtarı ilk imzalı politikada sabitlendi (geçiş, TOFU)")
		c.audit.Warn("kontrol imza anahtarı sabitlendi (geçiş)", nil)
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return p, fmt.Errorf("politika parse hatası: %w", err)
	}
	if c.minRules > 0 || c.baselineFile != "" {
		var baseline []apitypes.PolicyRule
		if c.baselineFile != "" {
			if raw, rerr := os.ReadFile(c.baselineFile); rerr == nil {
				_ = json.Unmarshal(raw, &baseline)
			} else {
				log.Warn().Err(rerr).Str("file", c.baselineFile).Msg("politika taban dosyası okunamadı")
			}
		}
		q, enforced, berr := policy.EnforceBaseline(p, c.minRules, baseline)
		if berr != nil {
			c.event("policy_rejected", apitypes.SeverityCritical, map[string]string{"reason": berr.Error()})
			return p, berr
		}
		if enforced {
			c.event("policy_baseline_enforced", apitypes.SeverityWarning, map[string]string{
				"reason":      "imzalı politika yerel tabanın altında; taban kurallar korundu",
				"rules_in":    fmt.Sprint(len(p.Rules)),
				"rules_after": fmt.Sprint(len(q.Rules)),
			})
		}
		p = q
	}
	return p, nil
}

func fetchPolicy(client *http.Client, serverURL, agentID string, eng *policy.Engine, features *policy.FeatureFlags, fpDB *monitor.FingerprintDB) error {
	// signed=1: imzalı zarf iste (sunucu eski ajanlara düz biçim verir; bu ajan
	// imzasız yanıtı openPolicy'de reddeder).
	url := serverURL + "/api/v1/policies/active?signed=1&agent_id=" + agentID
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("politika isteği başarısız: %w", err)
	}
	defer resp.Body.Close()

	// Yanıt gövdesini sınırla: ele geçirilmiş bir sunucunun sınırsız veriyle
	// ajan belleğini tüketmesini engeller (politika + gömülü parmak izleri için
	// fazlasıyla geniş tavan).
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxServerMessageBytes))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sunucu %d döndürdü: %.300s", resp.StatusCode, string(body))
	}

	p, err := ctl.openPolicy(body, agentID)
	if err != nil {
		return err
	}

	eng.Update(p)

	// İzleme bayraklarını sunucudan uygula (ve diske kalıcılaştır). Böylece
	// yeniden başlatmada ajan güncel ayarı sunucudan öğrenir; sunucu göndermezse
	// (nil) mevcut/son bilinen ayar korunur.
	if len(p.FeatureFlags) > 0 && features != nil {
		if flagBytes, err := json.Marshal(p.FeatureFlags); err == nil {
			if err := features.Update(flagBytes); err == nil {
				log.Info().Int("flags", len(p.FeatureFlags)).Msg("izleme bayrakları sunucudan uygulandı")
			}
		}
	}

	// Parmak izi veritabanını sunucudan uygula. nil → sunucu göndermedi
	// (eski sürüm), mevcut/son bilinen veritabanı korunur.
	if p.Fingerprints != nil && fpDB != nil {
		fpDB.UpdateFromServer(fingerprintEntries(p.Fingerprints))
	}

	mask := true
	if p.MaskSensitiveData != nil {
		mask = *p.MaskSensitiveData
	}
	monitor.SetMasking(mask)

	if len(p.Rules) == 0 {
		log.Warn().
			Str("url", url).
			Msg("sunucuda aktif politika kuralı yok — admin panelinden politika tanımlayın, aksi halde olaylar sunucuya gönderilmeyecek")
	} else {
		log.Info().
			Int("rules", len(p.Rules)).
			Int("version", p.Version).
			Msg("politika sunucudan başarıyla yüklendi")
	}
	return nil
}

func collectHealth(
	eng *policy.Engine,
	rep *reporter.Reporter,
	reg *monitorRegistry,
	ocr *monitor.OCRScanner,
	dataDir string,
	auditLog *audit.Logger,
) apitypes.AgentHealthData {
	sys := health.CollectSystem(dataDir)
	auditSeq, auditHash := auditLog.Head()
	repStats := rep.Stats()
	polStats := eng.Stats()

	status := "ok"
	if sys.CPUUsagePct > 90 || sys.MemFreeMB < 50 || sys.DiskFreeMB < 500 {
		status = "degraded"
	}
	if !repStats.Online {
		status = "degraded"
	}
	if polStats.RulesCount == 0 {
		status = "degraded"
	}

	return apitypes.AgentHealthData{
		Status:        status,
		Version:       agentVersion,
		UptimeSeconds: sys.UptimeSeconds,
		System: apitypes.AgentSystemStats{
			CPUUsagePct:   sys.CPUUsagePct,
			MemTotalMB:    sys.MemTotalMB,
			MemUsedMB:     sys.MemUsedMB,
			MemFreeMB:     sys.MemFreeMB,
			DiskTotalMB:   sys.DiskTotalMB,
			DiskFreeMB:    sys.DiskFreeMB,
			LoadAvg1m:     sys.LoadAvg1m,
			LoadAvg5m:     sys.LoadAvg5m,
			LoadAvg15m:    sys.LoadAvg15m,
			UptimeSeconds: sys.UptimeSeconds,
		},
		Monitors: reg.snapshot(),
		Reporter: apitypes.AgentReporterStats{
			SentTotal:    repStats.SentTotal,
			EventsQueued: repStats.EventsQueued,
			BufferSizeMB: repStats.BufferSizeMB,
			Online:       repStats.Online,
		},
		Policy: apitypes.AgentPolicyStats{
			Version:         polStats.Version,
			RulesCount:      polStats.RulesCount,
			ExclusionsCount: polStats.ExclusionsCount,
		},
		OCRAvailable: ocr.IsAvailable(),
		AuditHead: apitypes.AuditHeadInfo{
			Seq:  auditSeq,
			Hash: auditHash,
		},
		CheckedAt: time.Now().UTC(),
	}
}

func heartbeatLoop(
	client *http.Client,
	serverURL, agentID string,
	eng *policy.Engine,
	rep *reporter.Reporter,
	reg *monitorRegistry,
	ocr *monitor.OCRScanner,
	dataDir string,
	netKick <-chan struct{},
	auditLog *audit.Logger,
) {

	const onlineInterval = 30 * time.Second
	backoff := netutil.NewBackoff(30*time.Second, 15*time.Minute)

	sendOnce := func() bool {
		hd := collectHealth(eng, rep, reg, ocr, dataDir, auditLog)
		body, _ := json.Marshal(apitypes.HeartbeatRequest{
			AgentID: agentID,
			Status:  "active",
			Health:  hd,
		})
		req, _ := http.NewRequest(http.MethodPost,
			serverURL+"/api/v1/agents/heartbeat",
			bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			log.Warn().Err(err).Msg("heartbeat gönderilemedi")
			return false
		}
		resp.Body.Close()

		if resp.StatusCode < 400 {

			rep.NotifyOnline()
			return true
		}
		log.Warn().Int("status", resp.StatusCode).Msg("heartbeat sunucu hatası")
		return false
	}

	ok := sendOnce()

	for {
		var wait time.Duration
		if ok {
			backoff.Reset()
			wait = onlineInterval
		} else {
			wait = backoff.Next()
			log.Debug().Dur("next_heartbeat_in", wait).Msg("sunucu erişilemez, heartbeat aralığı uzatıldı")
		}

		// Zamanlayıcı dolana kadar bekle ama ağ değişikliği gelirse hemen uyan.
		select {
		case <-time.After(wait):
		case <-netKick:
			backoff.Reset()
			log.Debug().Msg("ağ değişikliği algılandı, heartbeat hemen gönderiliyor")
		}
		ok = sendOnce()
	}
}

func startHealthServer(
	addr string,
	agentID string,
	eng *policy.Engine,
	rep *reporter.Reporter,
	reg *monitorRegistry,
	ocr *monitor.OCRScanner,
	dataDir string,
	auditLog *audit.Logger,
) {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		hd := collectHealth(eng, rep, reg, ocr, dataDir, auditLog)
		w.Header().Set("Content-Type", "application/json")
		if hd.Status != "ok" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(hd)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"agent_id":%q,"version":%q}`, agentID, agentVersion)
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Info().Str("addr", addr).Msg("sağlık sunucusu başlatıldı")
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Warn().Err(err).Msg("sağlık sunucusu başlatılamadı")
	}
}
