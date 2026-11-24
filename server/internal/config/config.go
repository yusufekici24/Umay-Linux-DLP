package config

import (
	"fmt"
	"log/syslog"
	"os"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
)

type Config struct {
	Server     ServerConfig
	DB         DBConfig
	Redis      RedisConfig
	JWT        JWTConfig
	TLS        TLSConfig
	Notify     NotifyConfig
	OpenSearch OpenSearchConfig
}

type ServerConfig struct {
	AgentPort int
	AdminPort int
	Host      string // genel dinleme adresi (HOST)
	// AgentHost/AdminHost: AGENT_LISTEN / ADMIN_LISTEN ile ayrı ayrı ezilebilir
	// (örn. paneli yalnızca yönetim ağına bağlamak). Boşsa Host kullanılır.
	AgentHost string
	AdminHost string
}

type DBConfig struct {
	Host     string
	Port     int
	User     string
	Password string
	DBName   string
	SSLMode  string
	// SSLRootCert: DB_SSLROOTCERT — verify-ca/verify-full için CA paketi yolu.
	SSLRootCert string
}

type RedisConfig struct {
	Addr     string
	Password string
	DB       int
}

type JWTConfig struct {
	PrivateKeyPath string
	PublicKeyPath  string
}

type TLSConfig struct {
	CACertPath string
	CAKeyPath  string
	// IntermediateCertPath: ara CA sertifikası. Doluysa CAKeyPath ara CA'nın
	// anahtarıdır (kök anahtar sunucuda bulunmaz); CACertPath yalnızca kök CA'dır.
	IntermediateCertPath string
	ServerCertPath       string
	ServerKeyPath        string
}

type OpenSearchConfig struct {
	URL        string
	Username   string
	Password   string
	Index      string
	CACertPath string
	Insecure   bool
	// Yalnızca indeks ilk oluşturulurken uygulanır. Çok düğümlü kümede
	// OPENSEARCH_REPLICAS=1 önerilir; tek düğümde 0 doğru değerdir.
	Shards   int
	Replicas int
}

type NotifyConfig struct {
	EmailEnabled     bool
	SMTPHost         string
	SMTPPort         int
	SMTPUser         string
	SMTPPassword     string
	EmailFrom        string
	EmailRecipients  string
	SyslogEnabled    bool
	SyslogNetwork    string
	SyslogAddress    string
	WebhookEnabled   bool
	WebhookURL       string
	WebhookMethod    string
	WebhookHeaders   string
	SplunkEnabled    bool
	SplunkHECURL     string
	SplunkToken      string
	SplunkIndex      string
	SplunkSource     string
	SplunkSourceType string
	SplunkHost       string
	SplunkVerifyTLS  bool
	QRadarEnabled    bool
	QRadarNetwork    string
	QRadarAddress    string
	QRadarTag        string
	QRadarPriority   int
}

func Load() (*Config, error) {
	cfg := &Config{
		Server: ServerConfig{
			AgentPort: envInt("AGENT_PORT", 8443),
			AdminPort: envInt("ADMIN_PORT", 9443),
			Host:      env("HOST", "0.0.0.0"),
		},
		DB: DBConfig{
			Host:        env("DB_HOST", "localhost"),
			Port:        envInt("DB_PORT", 5432),
			User:        env("DB_USER", "dlp"),
			Password:    env("DB_PASSWORD", ""),
			DBName:      env("DB_NAME", "linuxdlp"),
			SSLRootCert: env("DB_SSLROOTCERT", ""),
		},
		Redis: RedisConfig{
			Addr:     env("REDIS_ADDR", "localhost:6379"),
			Password: env("REDIS_PASSWORD", ""),
			DB:       envInt("REDIS_DB", 0),
		},
		JWT: JWTConfig{
			PrivateKeyPath: env("JWT_PRIVATE_KEY", "certs/jwt_private.pem"),
			PublicKeyPath:  env("JWT_PUBLIC_KEY", "certs/jwt_public.pem"),
		},
		TLS: TLSConfig{
			CACertPath:           env("TLS_CA_CERT", "certs/ca.crt"),
			CAKeyPath:            env("TLS_CA_KEY", "certs/ca.key"),
			IntermediateCertPath: env("TLS_INTERMEDIATE_CERT", ""),
			ServerCertPath:       env("TLS_SERVER_CERT", "certs/server.crt"),
			ServerKeyPath:        env("TLS_SERVER_KEY", "certs/server.key"),
		},
		Notify: NotifyConfig{
			EmailEnabled:     envBool("EMAIL_ENABLED", false),
			SMTPHost:         env("SMTP_HOST", ""),
			SMTPPort:         envInt("SMTP_PORT", 587),
			SMTPUser:         env("SMTP_USER", ""),
			SMTPPassword:     env("SMTP_PASSWORD", ""),
			EmailFrom:        env("EMAIL_FROM", ""),
			EmailRecipients:  env("EMAIL_RECIPIENTS", ""),
			SyslogEnabled:    envBool("SYSLOG_ENABLED", false),
			SyslogNetwork:    env("SYSLOG_NETWORK", "udp"),
			SyslogAddress:    env("SYSLOG_ADDRESS", "localhost:514"),
			WebhookEnabled:   envBool("WEBHOOK_ENABLED", false),
			WebhookURL:       env("WEBHOOK_URL", ""),
			WebhookMethod:    env("WEBHOOK_METHOD", "POST"),
			WebhookHeaders:   env("WEBHOOK_HEADERS", ""),
			SplunkEnabled:    envBool("SPLUNK_ENABLED", false),
			SplunkHECURL:     env("SPLUNK_HEC_URL", ""),
			SplunkToken:      env("SPLUNK_HEC_TOKEN", ""),
			SplunkIndex:      env("SPLUNK_INDEX", "linuxdlp"),
			SplunkSource:     env("SPLUNK_SOURCE", "linuxdlp"),
			SplunkSourceType: env("SPLUNK_SOURCETYPE", "linuxdlp:event"),
			SplunkHost:       env("SPLUNK_HOST", "linuxdlp"),
			SplunkVerifyTLS:  envBool("SPLUNK_VERIFY_TLS", true),
			QRadarEnabled:    envBool("QRADAR_ENABLED", false),
			QRadarNetwork:    env("QRADAR_NETWORK", "udp"),
			QRadarAddress:    env("QRADAR_ADDRESS", "localhost:514"),
			QRadarTag:        env("QRADAR_TAG", "linuxdlp"),
			QRadarPriority:   envInt("QRADAR_PRIORITY", int(syslog.LOG_WARNING)),
		},
	}

	cfg.OpenSearch = OpenSearchConfig{
		URL:        env("OPENSEARCH_URL", ""),
		Username:   env("OPENSEARCH_USERNAME", ""),
		Password:   env("OPENSEARCH_PASSWORD", ""),
		Index:      env("OPENSEARCH_INDEX", "linuxdlp-events"),
		CACertPath: env("OPENSEARCH_CA_CERT", ""),
		Insecure:   envBool("OPENSEARCH_INSECURE", false),
		Shards:     envInt("OPENSEARCH_SHARDS", 1),
		Replicas:   envInt("OPENSEARCH_REPLICAS", 0),
	}

	cfg.Server.AgentHost = env("AGENT_LISTEN", cfg.Server.Host)
	cfg.Server.AdminHost = env("ADMIN_LISTEN", cfg.Server.Host)

	mode, warn := ResolveSSLMode(cfg.DB.Host, os.Getenv("DB_SSLMODE"))
	cfg.DB.SSLMode = mode
	if warn != "" {
		log.Warn().Msg(warn)
	}

	if cfg.DB.Password == "" {
		return nil, fmt.Errorf("DB_PASSWORD ortam değişkeni zorunlu")
	}

	return cfg, nil
}

// isLocalDBHost: loopback adresi veya UNIX soketi dizini (/ ile başlar).
func isLocalDBHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasPrefix(h, "/")
}

// ResolveSSLMode DB_SSLMODE kararını verir. Boşsa: yerel bağlantıda "disable"
// (mevcut davranış), uzak host'ta "verify-full". Uzak host'ta "disable"
// açıkça seçilirse uyarı döner (engellenmez: eski dağıtımlar kırılmasın).
func ResolveSSLMode(host, requested string) (mode, warning string) {
	requested = strings.TrimSpace(requested)
	local := isLocalDBHost(host)
	switch {
	case requested == "" && local:
		return "disable", ""
	case requested == "":
		return "verify-full", ""
	case requested == "disable" && !local:
		return requested, "DB_SSLMODE=disable: uzak veritabanı (" + host + ") bağlantısı şifresiz; verify-full önerilir"
	}
	return requested, ""
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		b, err := strconv.ParseBool(v)
		if err == nil {
			return b
		}
	}
	return fallback
}
