package search

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func tlsTestServer(t *testing.T, gotAuth *string) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotAuth != nil {
			u, p, ok := r.BasicAuth()
			if ok {
				*gotAuth = u + ":" + p
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return srv, caPath
}

func TestPingTLS(t *testing.T) {
	var auth string
	srv, caPath := tlsTestServer(t, &auth)
	otherCA := unrelatedCAFile(t)

	cases := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"doğru CA ile doğrulama", Config{URL: srv.URL, CACertPath: caPath}, false},
		{"yanlış CA reddedilir", Config{URL: srv.URL, CACertPath: otherCA}, true},
		{"CA yok: sistem kökleri ile reddedilir", Config{URL: srv.URL}, true},
		{"okunamayan CA: fail-closed", Config{URL: srv.URL, CACertPath: "/yok/ca.pem"}, true},
		{"açık Insecure kaçışı", Config{URL: srv.URL, Insecure: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := New(tc.cfg).Ping(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}

	auth = ""
	c := New(Config{URL: srv.URL, CACertPath: caPath, Username: "dlp_server", Password: "s3cret"})
	if err := c.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if auth != "dlp_server:s3cret" {
		t.Fatalf("basic auth başlığı beklenen değil: %q", auth)
	}
}

// httptest sunucuları aynı yerleşik sertifikayı paylaşır; "yanlış CA" için ilgisiz bir CA üretilir.
func unrelatedCAFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "baska-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "other.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
