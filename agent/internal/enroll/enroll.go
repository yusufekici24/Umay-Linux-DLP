package enroll

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/linuxdlp/agent/internal/controlsig"
)

// defaultDataDir writeConfig'in yazdığı agent.data_dir ile aynıdır.
const defaultDataDir = "/var/lib/dlp-agent"

func Run(enrollURL, token, caPath, certsDir, agentPort, configPath string, insecure bool) error {
	if err := os.MkdirAll(certsDir, 0750); err != nil {
		return fmt.Errorf("certs dizini oluşturulamadı: %w", err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("RSA anahtar üretilemedi: %w", err)
	}

	hostname, _ := os.Hostname()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{"LinuxDLP"},
		},
	}, key)
	if err != nil {
		return fmt.Errorf("CSR oluşturulamadı: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	httpClient, err := buildHTTPClient(caPath, insecure)
	if err != nil {
		return fmt.Errorf("HTTP istemcisi oluşturulamadı: %w", err)
	}

	payload, _ := json.Marshal(map[string]string{
		"token":    token,
		"csr":      string(csrPEM),
		"hostname": hostname,
	})

	resp, err := httpClient.Post(enrollURL+"/api/v1/enroll", "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("enrollment isteği gönderilemedi: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var errBody struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		return fmt.Errorf("sunucu enrollment reddetti (%d): %s", resp.StatusCode, errBody.Message)
	}

	var result struct {
		Cert       string `json:"cert"`
		CACert     string `json:"ca_cert"`
		ControlPub string `json:"control_pub"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("yanıt parse hatası: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	// Özel anahtar yalnızca sahibine okunabilir olmalı (0600). Sertifikalar
	// genel bilgidir, grup okumasına izin verilebilir (0640). agent.key'in
	// grup tarafından okunabilmesi istemci kimliğinin çalınması riskini doğurur.
	type certFile struct {
		data []byte
		mode os.FileMode
	}
	files := map[string]certFile{
		filepath.Join(certsDir, "agent.key"): {keyPEM, 0600},
		filepath.Join(certsDir, "agent.crt"): {[]byte(result.Cert), 0640},
		filepath.Join(certsDir, "ca.crt"):    {[]byte(result.CACert), 0640},
	}
	for path, f := range files {
		if err := os.WriteFile(path, f.data, f.mode); err != nil {
			return fmt.Errorf("%s yazılamadı: %w", path, err)
		}
		// WriteFile mevcut bir dosyanın iznini değiştirmez; açıkça uygula.
		if err := os.Chmod(path, f.mode); err != nil {
			return fmt.Errorf("%s izni ayarlanamadı: %w", path, err)
		}
	}

	// Sunucunun kontrol imza anahtarını SABİTLE (TOFU, O12). Açık kayıt işlemi
	// olduğu için mevcut pin'in üzerine yazar. Eski sunucu anahtar vermezse pin
	// ilk imzalı politikada oluşur (geçiş yolu).
	if result.ControlPub != "" {
		pin := controlsig.Pin{Path: filepath.Join(defaultDataDir, "control_pub.pem")}
		if err := pin.Set(result.ControlPub); err != nil {
			return fmt.Errorf("kontrol anahtarı sabitlenemedi: %w", err)
		}
		// Enroll root (postinst) ile çalışabilir; ajan (dlp-agent) okuyabilmeli.
		if u, uerr := user.Lookup("dlp-agent"); uerr == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(pin.Path, uid, gid)
		}
	}

	if err := writeConfig(configPath, certsDir, agentPort); err != nil {
		return fmt.Errorf("config yazılamadı: %w", err)
	}

	return nil
}

func writeConfig(configPath, certsDir, agentURL string) error {
	config := fmt.Sprintf(`server:
  url: "%s"

tls:
  ca_cert: "%s"
  cert: "%s"
  key: "%s"

agent:
  data_dir: "%s"
  log_dir: "/var/log/dlp-agent"

monitor:
  watch_paths:
    - "/home"
    - "/tmp"
    - "/media"
    - "/run/media"
    - "/mnt"
  exclude_paths:
    - "/proc"
    - "/sys"
    - "/dev"
  max_file_size_mb: 100

reporter:
  batch_size: 10
  flush_seconds: 5
  max_queue_size: 1000
  buffer_max_mb: 1024
`,
		agentURL,
		filepath.Join(certsDir, "ca.crt"),
		filepath.Join(certsDir, "agent.crt"),
		filepath.Join(certsDir, "agent.key"),
		defaultDataDir,
	)

	if err := os.MkdirAll(filepath.Dir(configPath), 0750); err != nil {
		return err
	}
	return os.WriteFile(configPath, []byte(config), 0640)
}

func buildHTTPClient(caPath string, insecure bool) (*http.Client, error) {
	tlsCfg := &tls.Config{}
	if insecure {
		// Yalnızca test ortamı: sunucu sertifikası doğrulanmaz. Enrollment
		// tamamlandıktan sonra ajan sunucudan aldığı CA sertifikasıyla mTLS kurar.
		tlsCfg.InsecureSkipVerify = true //nolint:gosec
	} else {
		caCert, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("CA sertifikası okunamadı (%s) — test ortamı için --insecure kullanın: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("CA sertifikası pool'a eklenemedi")
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}
