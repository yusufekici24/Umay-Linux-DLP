package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClampInt(t *testing.T) {
	cases := []struct {
		v, min, max, def, want int
	}{
		{0, 1, 100, 10, 10},     // v<=0 → def
		{-5, 1, 100, 10, 10},    // negatif → def
		{50, 1, 100, 10, 50},    // aralıkta → v
		{200, 1, 100, 10, 100},  // üst sınır
		{1, 10, 100, 50, 10},    // alt sınır (v>0 ama min altında)
	}
	for _, c := range cases {
		if got := clampInt(c.v, c.min, c.max, c.def); got != c.want {
			t.Errorf("clampInt(%d,%d,%d,%d) = %d, beklenen %d", c.v, c.min, c.max, c.def, got, c.want)
		}
	}
}

func TestLoad_ClampsAbsurdValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	cfgYAML := `server:
  url: "https://dlp-server:8443"
tls:
  ca_cert: "/etc/dlp-agent/certs/ca.crt"
  cert: "/etc/dlp-agent/certs/agent.crt"
  key: "/etc/dlp-agent/certs/agent.key"
monitor:
  max_file_size_mb: 999999
reporter:
  max_queue_size: 999999999
  buffer_max_mb: 999999
`
	if err := os.WriteFile(path, []byte(cfgYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load hata: %v", err)
	}
	if cfg.Monitor.MaxFileSizeMB != 2048 {
		t.Errorf("MaxFileSizeMB tavana sıkışmalı: %d", cfg.Monitor.MaxFileSizeMB)
	}
	if cfg.Reporter.MaxQueueSize != 1_000_000 {
		t.Errorf("MaxQueueSize tavana sıkışmalı: %d", cfg.Reporter.MaxQueueSize)
	}
	if cfg.Reporter.BufferMaxMB != 65536 {
		t.Errorf("BufferMaxMB tavana sıkışmalı: %d", cfg.Reporter.BufferMaxMB)
	}
}

func TestLoad_RejectsPlainHTTP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	cfgYAML := `server:
  url: "http://dlp-server:8443"
tls:
  ca_cert: "/x/ca.crt"
  cert: "/x/agent.crt"
  key: "/x/agent.key"
`
	if err := os.WriteFile(path, []byte(cfgYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("düz HTTP server.url reddedilmeli")
	}
}
