// dlp-agent-updater: dlp-agent-update.service tarafından (root, oneshot) çalıştırılan
// dar güncelleme yardımcısı. Mantık internal/updater paketindedir.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/updater"
	"github.com/linuxdlp/agent/internal/updatesig"
)

func main() {
	dir := flag.String("dir", "/var/lib/dlp-agent/update", "güncelleme dizini")
	bin := flag.String("binary", "/usr/bin/dlp-agent", "ajan binary yolu")
	service := flag.String("service", "dlp-agent.service", "systemd servis adı")
	healthURL := flag.String("health-url", "http://127.0.0.1:9090/health", "ajan sağlık uç noktası")
	flag.Parse()

	client := &http.Client{Timeout: 3 * time.Second}
	err := updater.Run(updater.Config{
		Dir:        *dir,
		BinaryPath: *bin,
		Verify:     updatesig.Verify,
		CurrentVersion: func() (string, error) {
			out, err := exec.Command(*bin, "-version").Output()
			return strings.TrimSpace(string(bytes.TrimSpace(out))), err
		},
		Restart: func() error { return exec.Command("systemctl", "restart", *service).Run() },
		Health: func() error {
			resp, err := client.Get(*healthURL)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			return nil
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "güncelleme başarısız:", err)
		os.Exit(1)
	}
}
