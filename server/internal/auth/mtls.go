package auth

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"

	"github.com/rs/zerolog/log"
)

// TLSConfig, ajan mTLS sunucusu (8443) için TLS yapılandırması üretir.
// isRevoked verilirse, el sıkışmada sunulan istemci sertifikasının seri
// numarası kontrol edilir; iptal edilmişse bağlantı reddedilir (gerçek-zamanlı
// CRL uygulaması). isRevoked nil olabilir (iptal kontrolü devre dışı).
func TLSConfig(caCertPath, serverCertPath, serverKeyPath string, isRevoked func(serial string) bool) (*tls.Config, error) {
	caCert, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("CA sertifikası okunamadı: %w", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("CA sertifikası pool'a eklenemedi")
	}

	serverCert, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
	if err != nil {
		return nil, fmt.Errorf("server sertifikası yüklenemedi: %w", err)
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,

		ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13,
	}

	if isRevoked != nil {
		// Normal zincir doğrulamasından sonra çalışır; doğrulanmış leaf
		// sertifikanın seri numarasını iptal listesine karşı kontrol eder.
		cfg.VerifyPeerCertificate = func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return nil
			}
			serial := verifiedChains[0][0].SerialNumber.String()
			if isRevoked(serial) {
				log.Warn().Str("serial", serial).Msg("iptal edilmiş sertifika ile bağlantı reddedildi")
				return fmt.Errorf("sertifika iptal edilmiş (serial=%s)", serial)
			}
			return nil
		}
	}

	return cfg, nil
}

func AdminTLSConfig(serverCertPath, serverKeyPath string) (*tls.Config, error) {
	serverCert, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
	if err != nil {
		return nil, fmt.Errorf("server sertifikası yüklenemedi: %w", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.NoClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func RequireMTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			log.Warn().Str("remote", r.RemoteAddr).Msg("mTLS sertifikası eksik, istek reddedildi")
			http.Error(w, "istemci sertifikası gerekli", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func ExtractCertSerial(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return r.TLS.PeerCertificates[0].SerialNumber.String()
}

// RequireNotRevoked, istemci sertifikasının iptal edilmediğini HER istekte
// kontrol eder. mTLS VerifyPeerCertificate yalnızca el sıkışmada çalıştığından,
// keep-alive ile yeniden kullanılan bağlantılarda iptalin anında etkili olması
// için istek-seviyesi bu kontrol gereklidir. Tüm ajan uçlarını sarmalar.
func RequireNotRevoked(isRevoked func(serial string) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isRevoked != nil {
				if serial := ExtractCertSerial(r); serial != "" && isRevoked(serial) {
					log.Warn().Str("serial", serial).Str("path", r.URL.Path).
						Msg("iptal edilmiş sertifikadan istek reddedildi")
					http.Error(w, "sertifika iptal edilmiş", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
