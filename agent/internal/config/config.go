package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	TLS      TLSConfig      `yaml:"tls"`
	Agent    AgentConfig    `yaml:"agent"`
	Monitor  MonitorConfig  `yaml:"monitor"`
	Reporter ReporterConfig `yaml:"reporter"`
	Policy   PolicyConfig   `yaml:"policy"`
}

// PolicyConfig imzalı politika için yerel taban (O12); boşsa davranış değişmez.
type PolicyConfig struct {
	// MinRules: politikada bundan az kural varsa BaselineFile'daki kurallar eklenir.
	// BaselineFile verilip MinRules 0 ise eşik 1'dir.
	MinRules int `yaml:"min_rules"`
	// BaselineFile: PolicyRule JSON dizisi içeren dosya (root:dlp-agent, ajan yazamaz).
	BaselineFile string `yaml:"baseline_file"`
}

type ServerConfig struct {
	URL string `yaml:"url"`
}

type TLSConfig struct {
	CACertPath string `yaml:"ca_cert"`
	CertPath   string `yaml:"cert"`
	KeyPath    string `yaml:"key"`
}

type AgentConfig struct {
	Version    string `yaml:"version"`
	DataDir    string `yaml:"data_dir"`
	LogDir     string `yaml:"log_dir"`
	HealthAddr string `yaml:"health_addr"`
}

type MonitorConfig struct {
	WatchPaths    []string `yaml:"watch_paths"`
	ExcludePaths  []string `yaml:"exclude_paths"`
	MaxFileSizeMB int      `yaml:"max_file_size_mb"`
	// QuarantineRetentionDays: karantinaya alınan dosyalar bu süreden sonra
	// otomatik silinir. 0 → varsayılan (60 gün).
	QuarantineRetentionDays int `yaml:"quarantine_retention_days"`
	// QuarantineWarnMB: karantina toplam boyutu bu eşiği aşınca uyarı loglanır
	// (silme yapılmaz). 0 → varsayılan (2048 MiB).
	QuarantineWarnMB int `yaml:"quarantine_warn_mb"`
}

type ReporterConfig struct {
	BatchSize    int   `yaml:"batch_size"`
	FlushSeconds int   `yaml:"flush_seconds"`
	MaxQueueSize int   `yaml:"max_queue_size"`
	BufferMaxMB  int64 `yaml:"buffer_max_mb"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("yapılandırma dosyası okunamadı (%s): %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("yapılandırma parse hatası: %w", err)
	}

	if cfg.Server.URL == "" {
		return nil, fmt.Errorf("server.url yapılandırması zorunlu")
	}
	// Şema https olmak ZORUNDA: düz HTTP downgrade'ini engeller ve WebSocket
	// stream'i "wss"+URL[5:] türettiği için https varsayımı bozulmamalıdır.
	cfg.Server.URL = strings.TrimRight(cfg.Server.URL, "/")
	if !strings.HasPrefix(cfg.Server.URL, "https://") {
		return nil, fmt.Errorf("server.url https:// ile başlamalı (mevcut: %q) — düz HTTP güvenli değil", cfg.Server.URL)
	}
	if cfg.TLS.CACertPath == "" || cfg.TLS.CertPath == "" || cfg.TLS.KeyPath == "" {
		return nil, fmt.Errorf("TLS sertifika yolları zorunlu")
	}

	if cfg.Agent.DataDir == "" {
		cfg.Agent.DataDir = "/var/lib/dlp-agent"
	}
	if cfg.Agent.LogDir == "" {
		cfg.Agent.LogDir = "/var/log/dlp-agent"
	}
	if cfg.Reporter.BatchSize == 0 {
		cfg.Reporter.BatchSize = 10
	}
	if cfg.Reporter.FlushSeconds == 0 {
		cfg.Reporter.FlushSeconds = 5
	}
	if cfg.Reporter.MaxQueueSize == 0 {
		cfg.Reporter.MaxQueueSize = 1000
	}
	if cfg.Reporter.BufferMaxMB == 0 {
		cfg.Reporter.BufferMaxMB = 1024
	}
	if cfg.Monitor.MaxFileSizeMB == 0 {
		cfg.Monitor.MaxFileSizeMB = 100
	}
	if cfg.Monitor.QuarantineRetentionDays == 0 {
		cfg.Monitor.QuarantineRetentionDays = 60
	}
	if cfg.Monitor.QuarantineWarnMB == 0 {
		cfg.Monitor.QuarantineWarnMB = 2048
	}
	if cfg.Agent.HealthAddr == "" {
		cfg.Agent.HealthAddr = "127.0.0.1:9090"
	}

	// Sayısal alanları makul aralıklara sıkıştır: kurcalanmış/hatalı bir
	// yapılandırmanın (örn. devasa kuyruk veya tampon) ajanı bellek/disk
	// tüketimine sürüklemesini engeller.
	cfg.Monitor.MaxFileSizeMB = clampInt(cfg.Monitor.MaxFileSizeMB, 1, 2048, 100)
	cfg.Monitor.QuarantineRetentionDays = clampInt(cfg.Monitor.QuarantineRetentionDays, 1, 3650, 60)
	cfg.Monitor.QuarantineWarnMB = clampInt(cfg.Monitor.QuarantineWarnMB, 1, 1<<20, 2048)
	cfg.Reporter.BatchSize = clampInt(cfg.Reporter.BatchSize, 1, 1000, 10)
	cfg.Reporter.FlushSeconds = clampInt(cfg.Reporter.FlushSeconds, 1, 3600, 5)
	cfg.Reporter.MaxQueueSize = clampInt(cfg.Reporter.MaxQueueSize, 10, 1_000_000, 1000)
	cfg.Reporter.BufferMaxMB = int64(clampInt(int(cfg.Reporter.BufferMaxMB), 1, 65536, 1024))

	return &cfg, nil
}

// clampInt v'yi [min,max] aralığına sıkıştırır; v <= 0 ise def döner.
func clampInt(v, min, max, def int) int {
	if v <= 0 {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func DefaultConfig() string {
	return `server:
  url: "https://dlp-server:8443"

tls:
  ca_cert: "/etc/dlp-agent/certs/ca.crt"
  cert: "/etc/dlp-agent/certs/agent.crt"
  key: "/etc/dlp-agent/certs/agent.key"

agent:
  version: "1.0.0"
  data_dir: "/var/lib/dlp-agent"
  log_dir: "/var/log/dlp-agent"

monitor:
  watch_paths:
    - "/home"
    - "/tmp"
    - "/media"
    - "/run/media"
    - "/mnt"
  # Bu listeye ek olarak agent ayrıca browser cache, IDE cache, node_modules,
  # /var/cache, /var/log, paket yöneticisi cache'leri gibi yaygın gürültü
  # kaynaklarını otomatik olarak hariç tutar (defaultExcludeSubstrings).
  exclude_paths:
    - "/proc"
    - "/sys"
    - "/dev"
    - "/run"
    - "/var/lib/docker"
    - "/var/lib/containerd"
    - "/var/lib/snapd"
    - "/snap"
  max_file_size_mb: 100

reporter:
  batch_size: 10
  flush_seconds: 5
  max_queue_size: 1000
`
}
