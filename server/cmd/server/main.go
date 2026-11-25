package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	stdlog "log"
	"log/syslog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"context"
	"io"
	"runtime"
	"time"

	"github.com/linuxdlp/server/internal/api"
	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/bootstrap"
	"github.com/linuxdlp/server/internal/cache"
	srvconfig "github.com/linuxdlp/server/internal/config"
	"github.com/linuxdlp/server/internal/ctrlsign"
	"github.com/linuxdlp/server/internal/db"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/kerb"
	"github.com/linuxdlp/server/internal/license"
	"github.com/linuxdlp/server/internal/notify"
	"github.com/linuxdlp/server/internal/revoke"
	"github.com/linuxdlp/server/internal/search"
	"github.com/linuxdlp/server/internal/secret"
	"github.com/linuxdlp/server/internal/telemetry"
	"github.com/linuxdlp/server/internal/version"
	"github.com/linuxdlp/server/internal/worker"
	"github.com/linuxdlp/server/internal/ws"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

func main() {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stdout})
	log.Info().Str("version", version.Full()).Msg("LinuxDLP Server başlatılıyor")

	cfg, err := srvconfig.Load()
	if err != nil {
		log.Fatal().Err(err).Msg("yapılandırma yüklenemedi")
	}

	// Sır şifreleme (AES-256-GCM): DB'deki hassas ayarları (SMTP/LDAP/Kerberos
	// parolaları) at-rest şifreler. Anahtar: DLP_SECRET_KEY env ya da dosya.
	// Dosya /var/lib altında tutulur — servis ProtectSystem=strict altında
	// /etc'ye yazamaz, oysa veri dizini yazılabilir ve kalıcıdır (restart'ta
	// aynı anahtar → şifreli sırlar çözülebilir).
	secretKeyFile := os.Getenv("SECRET_KEY_FILE")
	if secretKeyFile == "" {
		secretKeyFile = "/var/lib/dlp-server/secret.key"
	}
	if err := secret.Init(secretKeyFile); err != nil {
		log.Fatal().Err(err).Msg("sır şifreleme başlatılamadı (DLP_SECRET_KEY / SECRET_KEY_FILE kontrol edin)")
	}

	// Kontrol imza anahtarı (O12): politika ve yüksek etkili komutları imzalar.
	// Yoksa üretilir; ajanlar public kısmını ilk kayıtta sabitler. Yedeğe dahil
	// edin: kaybolursa filodaki ajanlar yeni anahtarı reddeder.
	ctrlKeyFile := os.Getenv("CONTROL_SIGN_KEY_FILE")
	if ctrlKeyFile == "" {
		ctrlKeyFile = "/var/lib/dlp-server/control_sign.key"
	}
	ctrlSigner, err := ctrlsign.LoadOrCreate(ctrlKeyFile)
	if err != nil {
		log.Fatal().Err(err).Msg("kontrol imza anahtarı yüklenemedi/üretilemedi")
	}
	api.SetControlSigner(ctrlSigner)

	gormDB, err := db.Connect(db.Config{
		Host: cfg.DB.Host, Port: cfg.DB.Port,
		User: cfg.DB.User, Password: cfg.DB.Password,
		DBName: cfg.DB.DBName, SSLMode: cfg.DB.SSLMode, SSLRootCert: cfg.DB.SSLRootCert,
	})
	if err != nil {
		log.Fatal().Err(err).Msg("veritabanı bağlantısı kurulamadı")
	}

	if err := bootstrap.Run(gormDB); err != nil {
		log.Fatal().Err(err).Msg("bootstrap başarısız")
	}

	redisClient, err := cache.New(cache.Config{
		Addr: cfg.Redis.Addr, Password: cfg.Redis.Password, DB: cfg.Redis.DB,
	})
	if err != nil {
		log.Fatal().Err(err).Msg("Redis bağlantısı kurulamadı")
	}
	defer redisClient.Close()

	privateKey, err := loadRSAPrivateKey(cfg.JWT.PrivateKeyPath)
	if err != nil {
		log.Fatal().Err(err).Msg("JWT private key yüklenemedi")
	}
	publicKey, err := loadRSAPublicKey(cfg.JWT.PublicKeyPath)
	if err != nil {
		log.Fatal().Err(err).Msg("JWT public key yüklenemedi")
	}
	jwtMgr := auth.NewJWTManager(privateKey, publicKey)
	// Token iptal listesi (Redis + bellek) ve kullanıcı var/aktif/rol kontrolü (≤30 sn önbellek).
	guard := auth.NewGuard(redisClient, func(id string) (auth.UserState, error) {
		var u models.AdminUser
		if err := gormDB.Select("role", "active", "tokens_valid_after").First(&u, "id = ?", id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return auth.UserState{}, auth.ErrUserNotFound
			}
			return auth.UserState{}, err
		}
		st := auth.UserState{Role: u.Role, Active: u.Active}
		if u.TokensValidAfter != nil {
			st.TokensValidAfter = *u.TokensValidAfter
		}
		return st, nil
	})
	jwtMgr.SetGuard(guard)

	hub := ws.NewHub()

	var searchClient *search.Client
	if cfg.OpenSearch.URL != "" {
		searchClient = search.New(search.Config{
			URL:        cfg.OpenSearch.URL,
			Username:   cfg.OpenSearch.Username,
			Password:   cfg.OpenSearch.Password,
			Index:      cfg.OpenSearch.Index,
			CACertPath: cfg.OpenSearch.CACertPath,
			Insecure:   cfg.OpenSearch.Insecure,
			Shards:     cfg.OpenSearch.Shards,
			Replicas:   cfg.OpenSearch.Replicas,
		})

		_ = searchClient.CreateIndex(nil)
	}

	notifyRecipients := []string{}
	if cfg.Notify.EmailRecipients != "" {
		notifyRecipients = strings.Split(cfg.Notify.EmailRecipients, ",")
	}
	notifier, err := notify.New(notify.Config{
		Email: notify.EmailConfig{
			Enabled:    cfg.Notify.EmailEnabled,
			SMTPHost:   cfg.Notify.SMTPHost,
			SMTPPort:   cfg.Notify.SMTPPort,
			Username:   cfg.Notify.SMTPUser,
			Password:   cfg.Notify.SMTPPassword,
			From:       cfg.Notify.EmailFrom,
			Recipients: notifyRecipients,
		},
		Syslog: notify.SyslogConfig{
			Enabled: cfg.Notify.SyslogEnabled,
			Network: cfg.Notify.SyslogNetwork,
			Address: cfg.Notify.SyslogAddress,
			Tag:     "linuxdlp",
		},
		Webhook: notify.WebhookConfig{
			Enabled: cfg.Notify.WebhookEnabled,
			URL:     cfg.Notify.WebhookURL,
			Method:  cfg.Notify.WebhookMethod,
			Headers: cfg.Notify.WebhookHeaders,
		},
		Splunk: notify.SplunkConfig{
			Enabled:    cfg.Notify.SplunkEnabled,
			HECURL:     cfg.Notify.SplunkHECURL,
			Token:      cfg.Notify.SplunkToken,
			Index:      cfg.Notify.SplunkIndex,
			Source:     cfg.Notify.SplunkSource,
			SourceType: cfg.Notify.SplunkSourceType,
			Host:       cfg.Notify.SplunkHost,
			VerifyTLS:  cfg.Notify.SplunkVerifyTLS,
		},
		QRadar: notify.QRadarConfig{
			Enabled:  cfg.Notify.QRadarEnabled,
			Network:  cfg.Notify.QRadarNetwork,
			Address:  cfg.Notify.QRadarAddress,
			Tag:      cfg.Notify.QRadarTag,
			Priority: syslog.Priority(cfg.Notify.QRadarPriority),
		},
	})
	if err != nil {
		log.Fatal().Err(err).Msg("notifier oluşturulamadı")
	}

	notifier = notifier.WithDB(gormDB)
	defer notifier.Close()

	numWorkers := runtime.NumCPU() * 2
	if numWorkers > 8 {
		numWorkers = 8
	}
	if v := os.Getenv("WORKER_COUNT"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &numWorkers); n != 1 || err != nil || numWorkers < 1 {
			numWorkers = 8
		}
	}
	rawRedis := cache.NewRawRedis(cfg.Redis.Addr, cfg.Redis.Password, cfg.Redis.DB, numWorkers+10)
	// SSE canlı olay yayıncısı: worker olay işleyince panele anında iletir.
	eventBroker := api.SharedEventBroker().WithGuard(guard)
	workerPool := worker.NewPool(numWorkers, gormDB, rawRedis, searchClient, notifier).
		WithPublisher(eventBroker.PublishEvent)
	ctx, cancelWorkers := context.WithCancel(context.Background())
	defer cancelWorkers()
	workerPool.Start(ctx)
	defer workerPool.Stop()
	log.Info().Int("workers", numWorkers).Msg("worker havuzu başlatıldı")

	// Performans örnekleyici: kuyruk derinliği, worker verimi ve OpenSearch
	// sayaçlarını periyodik örnekleyip bellekte son 1 saati tutar. Panel
	// grafiklerinin kaynağı budur; OpenSearch küme sorguları istek başına
	// değil burada, tur başına bir kez yapılır.
	perfSampler := telemetry.New(workerPool, searchClient, telemetry.DefaultInterval, telemetry.DefaultCapacity)
	perfSampler.Start(ctx)
	defer perfSampler.Stop()

	// Saklama süresi dolan olay/alarm kayıtlarını periyodik siler
	// (event_retention_days / alert_retention_days ayarları, A.5.33).
	worker.NewRetentionWorker(gormDB).WithSearch(searchClient).Start(ctx)

	// Zamanlanmış özet raporlarını (günlük/haftalık) e-posta ile gönderir.
	worker.NewScheduledReportWorker(gormDB, notifier).Start(ctx)

	rootCert, caCert, caKey, err := loadCAForEnrollment(cfg.TLS.CACertPath, cfg.TLS.IntermediateCertPath, cfg.TLS.CAKeyPath)
	if err != nil {
		log.Warn().Err(err).Msg("CA anahtar çifti yüklenemedi, enrollment devre dışı")
	}

	// Sertifika iptal listesi (CRL): iptal edilen ajan sertifikalarını bellekte
	// tutar, mTLS handshake'te kontrol eder ve CA-imzalı CRL dosyası üretir.
	crlPath := os.Getenv("CRL_PATH")
	if crlPath == "" {
		crlPath = "/var/lib/dlp-server/crl.pem"
	}
	revokeStore, err := revoke.NewStore(gormDB, caCert, caKey, crlPath)
	if err != nil {
		log.Fatal().Err(err).Msg("iptal listesi (CRL) yüklenemedi")
	}
	log.Info().Str("crl", crlPath).Msg("sertifika iptal listesi (CRL) etkin")

	healthHandler := api.NewHealthHandler(gormDB).WithDeps(redisClient, searchClient, workerPool, hub)
	agentHandler := api.NewAgentHandler(gormDB).WithNotifier(notifier)
	agentRemoteHandler := api.NewAgentRemoteHandler(gormDB, hub)
	revocationHandler := api.NewRevocationHandler(gormDB, revokeStore)

	kerbProvider := kerb.New()
	loadKerberos(gormDB, kerbProvider)

	authHandler := api.NewAuthHandler(gormDB, jwtMgr, redisClient).WithKerberos(kerbProvider)
	eventHandler := api.NewEventHandler(gormDB, notifier).WithQueue(workerPool)
	policyHandler := api.NewPolicyHandler(gormDB, hub)
	alertHandler := api.NewAlertHandler(gormDB, notifier)
	groupHandler := api.NewGroupHandler(gormDB)
	userHandler := api.NewUserHandler(gormDB).WithGuard(guard)
	settingsHandler := api.NewSettingsHandler(gormDB, hub).WithKerberos(kerbProvider)
	ldapHandler := api.NewLDAPHandler(gormDB).WithGuard(guard)
	reportHandler := api.NewReportHandler(gormDB)
	auditHandler := api.NewAuditHandler(gormDB)
	rbacHandler := api.NewRBACHandler(gormDB)
	// Lisans: /var/lib altında tutulur — servis ProtectSystem=strict altında
	// /etc'ye yazamaz; panelden yükleme için yazılabilir yol gerekir.
	licenseFile := os.Getenv("LICENSE_FILE")
	if licenseFile == "" {
		licenseFile = "/var/lib/dlp-server/license.lic"
	}
	licenseMgr := license.NewManager(licenseFile)
	switch licSt := licenseMgr.StatusNow(time.Now()); licSt.Status {
	case "licensed":
		log.Info().Str("customer", licSt.Customer).Int("max_agents", licSt.MaxAgents).
			Time("expires_at", *licSt.ExpiresAt).Msg("lisans geçerli")
	case "expired":
		log.Warn().Str("customer", licSt.Customer).Msg("lisans SÜRESİ DOLMUŞ — yeni ajan kaydı kapalı")
	default:
		log.Warn().Int("max_agents", licSt.MaxAgents).Str("detail", licSt.Detail).
			Msg("lisans yok — DEMO modda çalışılıyor")
	}
	licenseHandler := api.NewLicenseHandler(gormDB, licenseMgr)

	enrollmentHandler := api.NewEnrollmentHandler(gormDB, caCert, caKey).WithRoot(rootCert).WithLicense(licenseMgr)
	agentDebPath := os.Getenv("AGENT_DEB_PATH")
	if agentDebPath == "" {
		agentDebPath = "/opt/dlp-server/agent/dlp-agent.deb"
	}
	agentPackageHandler := api.NewAgentPackageHandler(gormDB, agentDebPath)

	// JWT + rota bazlı izin (auth.Rules, fail-closed): jwtMiddleware ile sarılan
	// her rota Rules'ta tanımlı olmak zorundadır.
	requirePerm := auth.RequirePermission(rbacHandler.ScreensForRole)
	jwtMiddleware := func(next http.Handler) http.Handler {
		return auth.RequireJWT(jwtMgr)(requirePerm(next))
	}
	requireAdmin := auth.RequireRole("admin")
	loginRateLimiter := auth.LoginRateLimiter(redisClient, nil)

	// Yazma ve arama uçlarına kimlik-doğrulamalı istemci başına hız sınırı.
	// Girdi doğrulaması tek başına, geçerli bir oturumla çöp kayıtların (grup/
	// politika/alarm) toplu üretilmesini engellemez; bu sınır sızma testlerinde
	// gözlemlenen "ekranların anlamsız verilerle dolması" senaryosunu kapatır.
	// trustedProxies=nil → istemci IP'si RemoteAddr'dan alınır (XFF taklidi
	// dikkate alınmaz).
	writeLimiter := auth.RateLimiter(redisClient, 60, time.Minute, nil)
	searchLimiter := auth.RateLimiter(redisClient, 30, time.Minute, nil)

	agentAuth := auth.AgentAuth(func(serial string) (string, error) {
		var agent models.Agent
		if err := gormDB.Select("id", "status").Where("cert_serial = ?", serial).First(&agent).Error; err != nil {
			return "", err
		}
		if !api.AgentMayCall(agent.Status) {
			return "", fmt.Errorf("ajan durumu izin vermiyor: %s", agent.Status)
		}
		return agent.ID, nil
	})

	agentMux := http.NewServeMux()
	agentMux.Handle("POST /api/v1/agents/register",
		auth.RequireMTLS(http.HandlerFunc(agentHandler.Register)))
	agentMux.Handle("POST /api/v1/agents/heartbeat",
		agentAuth(http.HandlerFunc(agentHandler.Heartbeat)))
	agentMux.Handle("POST /api/v1/events",
		agentAuth(http.HandlerFunc(eventHandler.Receive)))
	agentMux.Handle("GET /api/v1/policies/active",
		agentAuth(http.HandlerFunc(policyHandler.GetActive)))
	agentMux.Handle("GET /api/v1/policies/stream",
		agentAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := auth.GetClaims(r.Context())
			if claims == nil {
				http.Error(w, "yetkisiz", http.StatusUnauthorized)
				return
			}
			hub.ServeWS(w, r, claims.ActorID)
		})))

	adminMux := http.NewServeMux()

	adminMux.Handle("POST /api/v1/auth/login", loginRateLimiter(http.HandlerFunc(authHandler.Login)))

	adminMux.Handle("POST /api/v1/auth/mfa", loginRateLimiter(http.HandlerFunc(authHandler.MFALogin)))
	adminMux.Handle("POST /api/v1/me/password", jwtMiddleware(http.HandlerFunc(authHandler.ChangePassword)))
	adminMux.Handle("POST /api/v1/me/mfa/setup", jwtMiddleware(http.HandlerFunc(authHandler.MFASetup)))
	adminMux.Handle("POST /api/v1/me/mfa/enable", jwtMiddleware(http.HandlerFunc(authHandler.MFAEnable)))
	adminMux.Handle("POST /api/v1/me/mfa/disable", jwtMiddleware(http.HandlerFunc(authHandler.MFADisable)))
	adminMux.Handle("POST /api/v1/users/{id}/mfa/reset", jwtMiddleware(http.HandlerFunc(userHandler.MFAReset)))

	adminMux.Handle("POST /api/v1/auth/refresh", auth.RequireSameOrigin(auth.RateLimiter(redisClient, 30, time.Minute, nil)(http.HandlerFunc(authHandler.Refresh))))
	adminMux.Handle("POST /api/v1/auth/logout", jwtMiddleware(auth.RequireSameOrigin(http.HandlerFunc(authHandler.Logout))))
	adminMux.HandleFunc("GET /api/v1/auth/pubkey", authHandler.PublicKey)

	adminMux.HandleFunc("GET /api/v1/auth/kerberos", authHandler.KerberosLogin)

	adminMux.Handle("GET /api/v1/auth/kerberos/status", jwtMiddleware(requireAdmin(http.HandlerFunc(authHandler.KerberosStatus))))
	adminMux.Handle("POST /api/v1/auth/kerberos/keytab", jwtMiddleware(requireAdmin(http.HandlerFunc(authHandler.UploadKeytab))))

	adminMux.HandleFunc("GET /health", healthHandler.Health)

	// Prometheus /metrics — statik token ile korunur (Prometheus bearer_token
	// ile scrape eder). METRICS_TOKEN tanımlı değilse endpoint devre dışıdır
	// (metrikler yetkisiz sızmasın). Token karşılaştırması sabit-zamanlıdır.
	if metricsToken := os.Getenv("METRICS_TOKEN"); metricsToken != "" {
		metricsHandler := api.NewMetricsHandler(gormDB, workerPool, hub)
		adminMux.Handle("GET /metrics", auth.RequireStaticToken(metricsToken)(http.HandlerFunc(metricsHandler.Serve)))
		log.Info().Msg("Prometheus /metrics endpoint etkin (token korumalı)")
	}

	adminMux.Handle("GET /api/v1/health/detailed", jwtMiddleware(http.HandlerFunc(healthHandler.Detailed)))

	// Performans/kapasite raporu — altyapı iç durumunu (OpenSearch shard'ları,
	// disk, heap, kuyruk) açtığı için admin ile sınırlı.
	performanceHandler := api.NewPerformanceHandler(gormDB, rawRedis, workerPool, searchClient, perfSampler, numWorkers)
	adminMux.Handle("GET /api/v1/performance", jwtMiddleware(requireAdmin(http.HandlerFunc(performanceHandler.Report))))

	adminMux.Handle("GET /api/v1/license", jwtMiddleware(http.HandlerFunc(licenseHandler.Status)))
	adminMux.Handle("POST /api/v1/license", jwtMiddleware(requireAdmin(http.HandlerFunc(licenseHandler.Upload))))

	adminMux.Handle("GET /api/v1/agents", jwtMiddleware(http.HandlerFunc(agentHandler.List)))
	// Not: Literal "revoked"/"crl.pem" path'leri {id} joker'inden önce eşleşir (Go 1.22 mux).
	adminMux.Handle("GET /api/v1/agents/revoked", jwtMiddleware(http.HandlerFunc(revocationHandler.ListRevoked)))
	adminMux.Handle("GET /api/v1/agents/{id}", jwtMiddleware(http.HandlerFunc(agentHandler.Get)))
	adminMux.Handle("DELETE /api/v1/agents/{id}", jwtMiddleware(requireAdmin(http.HandlerFunc(agentHandler.Delete))))
	adminMux.Handle("GET /api/v1/agents/{id}/health", jwtMiddleware(http.HandlerFunc(agentHandler.GetHealth)))
	adminMux.Handle("PATCH /api/v1/agents/{id}/group", jwtMiddleware(requireAdmin(http.HandlerFunc(groupHandler.AssignAgent))))
	// Sertifika iptal (CRL)
	adminMux.Handle("POST /api/v1/agents/{id}/approve", jwtMiddleware(requireAdmin(http.HandlerFunc(agentHandler.Approve))))
	adminMux.Handle("POST /api/v1/agents/{id}/revoke", jwtMiddleware(requireAdmin(http.HandlerFunc(revocationHandler.Revoke))))
	adminMux.Handle("POST /api/v1/agents/{id}/unrevoke", jwtMiddleware(requireAdmin(http.HandlerFunc(revocationHandler.Unrevoke))))
	adminMux.Handle("GET /api/v1/crl.pem", jwtMiddleware(http.HandlerFunc(revocationHandler.ServeCRL)))

	adminMux.Handle("GET /api/v1/groups", jwtMiddleware(http.HandlerFunc(groupHandler.List)))
	adminMux.Handle("POST /api/v1/groups", jwtMiddleware(requireAdmin(writeLimiter(http.HandlerFunc(groupHandler.Create)))))
	adminMux.Handle("PUT /api/v1/groups/{id}", jwtMiddleware(requireAdmin(writeLimiter(http.HandlerFunc(groupHandler.Update)))))
	adminMux.Handle("DELETE /api/v1/groups/{id}", jwtMiddleware(requireAdmin(http.HandlerFunc(groupHandler.Delete))))

	adminMux.Handle("POST /api/v1/groups/{id}/agents", jwtMiddleware(requireAdmin(http.HandlerFunc(groupHandler.BulkAssign))))

	adminMux.Handle("POST /api/v1/groups/{id}/restart", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.GroupRestart))))
	adminMux.Handle("POST /api/v1/groups/{id}/update", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.GroupUpdate))))

	adminMux.Handle("POST /api/v1/agents/{id}/restart", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.Restart))))
	adminMux.Handle("POST /api/v1/agents/{id}/reload", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.ReloadConfig))))
	adminMux.Handle("POST /api/v1/agents/{id}/shutdown", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.Shutdown))))
	adminMux.Handle("POST /api/v1/agents/{id}/update", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.Update))))
	adminMux.Handle("POST /api/v1/agents/{id}/report-health", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.ReportHealth))))
	adminMux.Handle("GET /api/v1/agents/{id}/quarantine", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.QuarantineList))))
	adminMux.Handle("POST /api/v1/agents/{id}/quarantine/restore", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.QuarantineRestore))))
	adminMux.Handle("POST /api/v1/agents/{id}/quarantine/delete", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.QuarantineDelete))))
	adminMux.Handle("POST /api/v1/agents/restart-all", jwtMiddleware(requireAdmin(http.HandlerFunc(agentRemoteHandler.BroadcastRestart))))

	// Aşamalı (canary) ajan güncellemesi
	rolloutHandler := api.NewRolloutHandler(gormDB, hub)
	rolloutHandler.StartSoakWorker(ctx)
	adminMux.Handle("GET /api/v1/rollouts", jwtMiddleware(http.HandlerFunc(rolloutHandler.List)))
	adminMux.Handle("POST /api/v1/rollouts", jwtMiddleware(requireAdmin(http.HandlerFunc(rolloutHandler.Create))))
	adminMux.Handle("POST /api/v1/rollouts/{id}/promote", jwtMiddleware(requireAdmin(http.HandlerFunc(rolloutHandler.Promote))))
	adminMux.Handle("POST /api/v1/rollouts/{id}/abort", jwtMiddleware(requireAdmin(http.HandlerFunc(rolloutHandler.Abort))))

	adminMux.Handle("GET /api/v1/events", jwtMiddleware(http.HandlerFunc(eventHandler.List)))
	// SSE canlı olay akışı (EventSource → query token kabul eder)
	adminMux.Handle("POST /api/v1/events/stream-ticket", jwtMiddleware(http.HandlerFunc(eventBroker.StreamTicket)))
	// Akış JWT yerine kısa ömürlü tek kullanımlık biletle açılır (bilet jwtMiddleware+Rules'tan geçerek alınır).
	adminMux.HandleFunc("GET /api/v1/events/stream", eventBroker.Stream)
	adminMux.Handle("GET /api/v1/events/dead-letter", jwtMiddleware(http.HandlerFunc(eventHandler.DeadLetterStatus)))
	adminMux.Handle("POST /api/v1/events/dead-letter/requeue", jwtMiddleware(requireAdmin(http.HandlerFunc(eventHandler.DeadLetterRequeue))))
	adminMux.Handle("POST /api/v1/events/index-dead-letter/requeue", jwtMiddleware(requireAdmin(http.HandlerFunc(eventHandler.IndexDeadLetterRequeue))))

	fingerprintHandler := api.NewFingerprintHandler(gormDB, hub)
	adminMux.Handle("GET /api/v1/fingerprints", jwtMiddleware(http.HandlerFunc(fingerprintHandler.List)))
	adminMux.Handle("POST /api/v1/fingerprints", jwtMiddleware(requireAdmin(http.HandlerFunc(fingerprintHandler.Create))))
	adminMux.Handle("DELETE /api/v1/fingerprints/{id}", jwtMiddleware(requireAdmin(http.HandlerFunc(fingerprintHandler.Delete))))

	adminMux.Handle("GET /api/v1/policies", jwtMiddleware(http.HandlerFunc(policyHandler.List)))
	adminMux.Handle("POST /api/v1/policies", jwtMiddleware(requireAdmin(writeLimiter(http.HandlerFunc(policyHandler.Create)))))
	adminMux.Handle("PUT /api/v1/policies/{id}", jwtMiddleware(requireAdmin(writeLimiter(http.HandlerFunc(policyHandler.Update)))))
	adminMux.Handle("DELETE /api/v1/policies/{id}", jwtMiddleware(requireAdmin(http.HandlerFunc(policyHandler.Delete))))

	adminMux.Handle("GET /api/v1/alerts", jwtMiddleware(http.HandlerFunc(alertHandler.List)))
	adminMux.Handle("POST /api/v1/alerts/{id}/acknowledge", jwtMiddleware(http.HandlerFunc(alertHandler.Acknowledge)))
	adminMux.Handle("PATCH /api/v1/alerts/{id}/triage", jwtMiddleware(http.HandlerFunc(alertHandler.UpdateTriage)))
	adminMux.Handle("GET /api/v1/alerts/{id}/comments", jwtMiddleware(http.HandlerFunc(alertHandler.ListComments)))
	adminMux.Handle("POST /api/v1/alerts/{id}/comments", jwtMiddleware(writeLimiter(http.HandlerFunc(alertHandler.AddComment))))
	adminMux.Handle("POST /api/v1/alerts/{id}/email", jwtMiddleware(http.HandlerFunc(alertHandler.SendEmail)))

	adminMux.Handle("POST /api/v1/notify/test-email", jwtMiddleware(requireAdmin(http.HandlerFunc(alertHandler.TestEmail))))
	adminMux.Handle("POST /api/v1/notify/test-webhook", jwtMiddleware(requireAdmin(http.HandlerFunc(alertHandler.TestWebhook))))

	adminMux.Handle("GET /api/v1/users", jwtMiddleware(requireAdmin(http.HandlerFunc(userHandler.List))))
	adminMux.Handle("POST /api/v1/users", jwtMiddleware(requireAdmin(http.HandlerFunc(userHandler.Create))))
	adminMux.Handle("PATCH /api/v1/users/{id}", jwtMiddleware(requireAdmin(http.HandlerFunc(userHandler.Update))))
	adminMux.Handle("DELETE /api/v1/users/{id}", jwtMiddleware(requireAdmin(http.HandlerFunc(userHandler.Delete))))

	adminMux.Handle("GET /api/v1/settings", jwtMiddleware(requireAdmin(http.HandlerFunc(settingsHandler.List))))
	adminMux.Handle("PATCH /api/v1/settings", jwtMiddleware(requireAdmin(http.HandlerFunc(settingsHandler.Update))))
	adminMux.Handle("GET /api/v1/settings/{key}", jwtMiddleware(requireAdmin(http.HandlerFunc(settingsHandler.Get))))

	adminMux.Handle("POST /api/v1/ldap/test", jwtMiddleware(requireAdmin(http.HandlerFunc(ldapHandler.Test))))
	adminMux.Handle("GET /api/v1/ldap/users", jwtMiddleware(requireAdmin(http.HandlerFunc(ldapHandler.SearchUsers))))
	adminMux.Handle("POST /api/v1/ldap/import", jwtMiddleware(requireAdmin(http.HandlerFunc(ldapHandler.ImportUser))))
	adminMux.Handle("POST /api/v1/ldap/sync", jwtMiddleware(requireAdmin(http.HandlerFunc(ldapHandler.SyncGroups))))

	adminMux.Handle("GET /api/v1/reports/dashboard", jwtMiddleware(http.HandlerFunc(reportHandler.Dashboard)))
	adminMux.Handle("GET /api/v1/reports/events/summary", jwtMiddleware(http.HandlerFunc(reportHandler.EventSummary)))
	adminMux.Handle("GET /api/v1/reports/users/activity", jwtMiddleware(http.HandlerFunc(reportHandler.UserActivityReport)))
	adminMux.Handle("GET /api/v1/reports/compliance", jwtMiddleware(requireAdmin(http.HandlerFunc(reportHandler.ComplianceReport))))
	adminMux.Handle("GET /api/v1/reports/events/export", jwtMiddleware(http.HandlerFunc(reportHandler.ExportEvents)))
	adminMux.Handle("GET /api/v1/reports/alerts/export", jwtMiddleware(http.HandlerFunc(reportHandler.ExportAlerts)))
	adminMux.Handle("GET /api/v1/reports/by-rule", jwtMiddleware(http.HandlerFunc(reportHandler.ByRule)))
	adminMux.Handle("GET /api/v1/reports/by-group", jwtMiddleware(http.HandlerFunc(reportHandler.ByGroup)))
	adminMux.Handle("GET /api/v1/reports/sensitive-types", jwtMiddleware(http.HandlerFunc(reportHandler.SensitiveDataTypes)))
	adminMux.Handle("GET /api/v1/reports/user-risk", jwtMiddleware(http.HandlerFunc(reportHandler.UserRiskReport)))
	adminMux.Handle("GET /api/v1/reports/agent-detail", jwtMiddleware(http.HandlerFunc(reportHandler.AgentReport)))
	adminMux.Handle("GET /api/v1/reports/rule-detail", jwtMiddleware(http.HandlerFunc(reportHandler.RuleReport)))

	adminMux.Handle("GET /api/v1/audit", jwtMiddleware(http.HandlerFunc(auditHandler.List)))
	adminMux.Handle("GET /api/v1/audit/verify", jwtMiddleware(http.HandlerFunc(auditHandler.Verify)))

	adminMux.Handle("GET /api/v1/me", jwtMiddleware(http.HandlerFunc(rbacHandler.Me)))
	adminMux.Handle("GET /api/v1/rbac/roles", jwtMiddleware(requireAdmin(http.HandlerFunc(rbacHandler.ListRoles))))
	adminMux.Handle("POST /api/v1/rbac/roles", jwtMiddleware(requireAdmin(http.HandlerFunc(rbacHandler.CreateRole))))
	adminMux.Handle("PUT /api/v1/rbac/roles/{name}", jwtMiddleware(requireAdmin(http.HandlerFunc(rbacHandler.UpdateRole))))
	adminMux.Handle("DELETE /api/v1/rbac/roles/{name}", jwtMiddleware(requireAdmin(http.HandlerFunc(rbacHandler.DeleteRole))))

	adminMux.Handle("POST /api/v1/enrollment/tokens", jwtMiddleware(requireAdmin(http.HandlerFunc(enrollmentHandler.CreateToken))))
	adminMux.Handle("GET /api/v1/enrollment/tokens", jwtMiddleware(requireAdmin(http.HandlerFunc(enrollmentHandler.ListTokens))))
	adminMux.Handle("DELETE /api/v1/enrollment/tokens/{id}", jwtMiddleware(requireAdmin(http.HandlerFunc(enrollmentHandler.DeleteToken))))

	adminMux.Handle("POST /api/v1/enroll", http.HandlerFunc(enrollmentHandler.Enroll))

	adminMux.Handle("GET /api/v1/agent/download", jwtMiddleware(requireAdmin(http.HandlerFunc(agentPackageHandler.Download))))
	adminMux.Handle("GET /api/v1/agent/package/info", jwtMiddleware(requireAdmin(http.HandlerFunc(agentPackageHandler.PackageInfo))))
	adminMux.Handle("POST /api/v1/agent/token/regenerate", jwtMiddleware(requireAdmin(http.HandlerFunc(agentPackageHandler.RegenerateToken))))

	adminMux.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		authed := false
		if ah := r.Header.Get("Authorization"); strings.HasPrefix(ah, "Bearer ") {
			if _, err := jwtMgr.Authenticate(r.Context(), strings.TrimPrefix(ah, "Bearer ")); err == nil {
				authed = true
			}
		}
		if authed {
			fmt.Fprintf(w, `{"version":%q,"build_commit":%q,"build_date":%q}`,
				version.String(), version.BuildCommit, version.BuildDate)
		} else {
			fmt.Fprintf(w, `{"version":%q}`, version.String())
		}
	})

	if searchClient != nil {
		searchHandler := api.NewSearchHandler(searchClient)
		adminMux.Handle("GET /api/v1/search", jwtMiddleware(requireAdmin(searchLimiter(http.HandlerFunc(searchHandler.Search)))))
	}

	webDir := os.Getenv("WEB_DIR")
	if webDir == "" {
		webDir = "web/dist"
	}
	indexPath := filepath.Join(webDir, "index.html")
	log.Info().Str("web_dir", webDir).Msg("statik web arayüzü dizini")

	staticFS := http.FileServer(http.Dir(webDir))
	adminMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}

		if _, err := os.Stat(filepath.Join(webDir, r.URL.Path)); os.IsNotExist(err) {
			http.ServeFile(w, r, indexPath)
			return
		}
		staticFS.ServeHTTP(w, r)
	})

	tlsErrLogger := stdlog.New(io.Discard, "", 0)

	agentTLSCfg, err := auth.TLSConfig(cfg.TLS.CACertPath, cfg.TLS.ServerCertPath, cfg.TLS.ServerKeyPath, revokeStore.IsRevoked)
	if err != nil {
		log.Fatal().Err(err).Msg("agent TLS yapılandırması kurulamadı")
	}
	agentServer := &http.Server{
		Addr: fmt.Sprintf("%s:%d", cfg.Server.AgentHost, cfg.Server.AgentPort),
		// İptal kontrolü (RequireNotRevoked) tüm ajan uçlarını sarmalar — keep-alive
		// bağlantılarda bile iptal bir sonraki istekte etkili olur.
		Handler:   auth.SecurityHeaders(true)(auth.RequireNotRevoked(revokeStore.IsRevoked)(auth.MaxBodySize(10 << 20)(agentMux))),
		TLSConfig: agentTLSCfg,
		ErrorLog:  tlsErrLogger,
		// Read/WriteTimeout yok: ajan politika akışı ve SSE uzun yaşar.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	adminTLSCfg, err := auth.AdminTLSConfig(cfg.TLS.ServerCertPath, cfg.TLS.ServerKeyPath)
	if err != nil {
		log.Fatal().Err(err).Msg("admin TLS yapılandırması kurulamadı")
	}
	// Global API hız sınırı: istemci IP'si başına tüm /api/ istekleri (yoldan
	// bağımsız). Statik SPA varlıkları sayılmaz. Kimlik doğrulamadan önce toplam
	// hacmi frenler — dağıtık kötüye kullanım/DoS'a karşı derinlemesine savunma.
	apiLimiter := auth.APIRateLimiter(redisClient, 600, time.Minute, nil)
	adminServer := &http.Server{
		Addr: fmt.Sprintf("%s:%d", cfg.Server.AdminHost, cfg.Server.AdminPort),
		// 25MB: parmak izi referans dokümanı yüklemeleri (20MB) + form payı.
		Handler:   auth.SecurityHeaders(false)(apiLimiter(auth.MaxBodySize(25 << 20)(adminMux))),
		TLSConfig: adminTLSCfg,
		ErrorLog:  tlsErrLogger,
		// Read/WriteTimeout yok: SSE canlı akışı ve büyük yüklemeler bozulmasın.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Info().Int("port", cfg.Server.AgentPort).Msg("Agent API (mTLS) başlatıldı")
		if err := agentServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msg("agent sunucu hatası")
		}
	}()

	go func() {
		log.Info().Int("port", cfg.Server.AdminPort).Msg("Admin API (TLS) başlatıldı")
		if err := adminServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msg("admin sunucu hatası")
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Info().Msg("sunucu kapatılıyor, aktif istekler bekleniyor...")

	// Yeni bağlantı kabulünü durdur, uçuştaki istekleri tamamla. WebSocket
	// (hijacked) bağlantılar Shutdown tarafından beklenmez; 10sn üst sınırdır.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := adminServer.Shutdown(shutdownCtx); err != nil {
		log.Warn().Err(err).Msg("admin sunucu düzgün kapatılamadı")
	}
	if err := agentServer.Shutdown(shutdownCtx); err != nil {
		log.Warn().Err(err).Msg("agent sunucu düzgün kapatılamadı")
	}
	log.Info().Msg("HTTP sunucular kapatıldı")
}

func loadKerberos(gormDB *gorm.DB, p *kerb.Provider) {
	get := func(key string) string {
		var s models.AppSetting
		if err := gormDB.Where("key = ?", key).First(&s).Error; err != nil {
			return ""
		}
		return s.Value
	}
	enabled := get("kerberos_enabled")
	p.SetEnabled(enabled == "true" || enabled == "1" || enabled == "on")
	if b64 := secret.DecryptSecret(get("kerberos_keytab_b64")); b64 != "" {
		if err := p.SetFromBase64(b64); err != nil {
			log.Warn().Err(err).Msg("Kerberos keytab yüklenemedi (geçersiz), Kerberos devre dışı")
		} else {
			log.Info().Msg("Kerberos keytab yüklendi")
		}
	}
}

func loadRSAPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("PEM decode hatası")
	}

	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("private key parse hatası (PKCS1 ve PKCS8 denendi): %w", err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key RSA formatında değil")
	}
	return rsaKey, nil
}

// loadCAForEnrollment imzalayıcıyı yükler. intermCertPath boşsa eski kurulum:
// kök CA doğrudan imzalar. Doluysa keyPath ara CA anahtarıdır ve imzalayan ara
// CA olur; kök yalnızca güven çapası (ajanlara dağıtılan ca.crt) olarak döner.
// Dönüş: kök, imzalayan sertifika, imzalayan anahtar.
func loadCAForEnrollment(caCertPath, intermCertPath, keyPath string) (root, issuer *x509.Certificate, key *rsa.PrivateKey, err error) {
	if root, err = loadCertFile(caCertPath); err != nil {
		return nil, nil, nil, fmt.Errorf("CA cert: %w", err)
	}
	issuer = root
	if intermCertPath != "" {
		if issuer, err = loadCertFile(intermCertPath); err != nil {
			return nil, nil, nil, fmt.Errorf("ara CA cert: %w", err)
		}
		if err = issuer.CheckSignatureFrom(root); err != nil {
			return nil, nil, nil, fmt.Errorf("ara CA kök tarafından imzalanmamış: %w", err)
		}
	}
	if key, err = loadRSAPrivateKey(keyPath); err != nil {
		return nil, nil, nil, fmt.Errorf("CA key yüklenemedi: %w", err)
	}
	if pub, ok := issuer.PublicKey.(*rsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, nil, fmt.Errorf("CA anahtarı imzalayan sertifikayla eşleşmiyor")
	}
	return root, issuer, key, nil
}

func loadCertFile(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("okunamadı: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("PEM decode hatası")
	}
	return x509.ParseCertificate(block.Bytes)
}

func loadRSAPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("PEM decode hatası")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("RSA public key değil")
	}
	return rsaPub, nil
}
