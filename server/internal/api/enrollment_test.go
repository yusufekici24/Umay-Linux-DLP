package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
)

// --- Token özeti ---

func TestEnrollmentTokenHashAndCompare(t *testing.T) {
	raw := "abc123"
	tok := models.EnrollmentToken{Token: models.HashEnrollmentToken(raw), Hashed: true}
	if tok.Token == raw || len(tok.Token) != 64 {
		t.Fatalf("saklanan değer SHA-256 hex özeti olmalı: %q", tok.Token)
	}
	if !tok.TokenMatches(raw) {
		t.Error("doğru token eşleşmeli")
	}
	for _, bad := range []string{"", "abc124", tok.Token} { // özetin kendisi ham token olarak geçmez
		if tok.TokenMatches(bad) {
			t.Errorf("yanlış token eşleşti: %q", bad)
		}
	}
}

// --- Atomik kullanım + lisans sınırı (sahte, mutex'li depo) ---

type fakeToken struct {
	max, used int
	exp       time.Time
}

type fakeEnrollStore struct {
	mu     sync.Mutex
	tokens map[string]*fakeToken
	agents int
}

type fakeTx struct{ s *fakeEnrollStore }

// Atomic gerçek depodaki advisory lock + transaction'ı taklit eder: tek seferde
// bir işlem; hata dönerse durum geri alınır.
func (s *fakeEnrollStore) Atomic(fn func(enrollTx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	saved := map[string]fakeToken{}
	for k, v := range s.tokens {
		saved[k] = *v
	}
	agents := s.agents
	if err := fn(fakeTx{s}); err != nil {
		for k, v := range saved {
			c := v
			s.tokens[k] = &c
		}
		s.agents = agents
		return err
	}
	return nil
}

// SQL'deki WHERE (max_uses < 0 OR used_count < max_uses) AND expires_at > now.
func (t fakeTx) ConsumeToken(hash string, now time.Time) (bool, error) {
	tk, ok := t.s.tokens[hash]
	if !ok || !(tk.max < 0 || tk.used < tk.max) || !tk.exp.After(now) {
		return false, nil
	}
	tk.used++
	return true, nil
}
func (t fakeTx) CountAgents() (int64, error) { return int64(t.s.agents), nil }
func (t fakeTx) CreatePlaceholder(string, string, string, time.Time) error {
	t.s.agents++
	return nil
}

func runConcurrentEnroll(s *fakeEnrollStore, n int, hash string, lic func(int64) error) (ok, spent, denied int64) {
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := reserveEnrollment(s, lic, hash, time.Now(), fmt.Sprint(i), "h", "1.1.1.1")
			var d enrollDenied
			switch {
			case err == nil:
				atomic.AddInt64(&ok, 1)
			case errors.Is(err, errTokenSpent):
				atomic.AddInt64(&spent, 1)
			case errors.As(err, &d):
				atomic.AddInt64(&denied, 1)
			default:
				panic(err)
			}
		}(i)
	}
	wg.Wait()
	return
}

func TestReserveEnrollment_TokenLimitNotExceeded(t *testing.T) {
	s := &fakeEnrollStore{tokens: map[string]*fakeToken{"h": {max: 5, exp: time.Now().Add(time.Hour)}}}
	ok, spent, _ := runConcurrentEnroll(s, 100, "h", nil)
	if ok != 5 || spent != 95 || s.tokens["h"].used != 5 || s.agents != 5 {
		t.Fatalf("ok=%d spent=%d used=%d agents=%d; beklenen 5/95/5/5", ok, spent, s.tokens["h"].used, s.agents)
	}
}

func TestReserveEnrollment_LicenseLimitNotExceeded(t *testing.T) {
	// Sınırsız (-1) token + demo lisansı 3 ajan: aynı anda 50 kayıt yalnızca 3 olur.
	s := &fakeEnrollStore{tokens: map[string]*fakeToken{"h": {max: -1, exp: time.Now().Add(time.Hour)}}}
	lic := func(active int64) error {
		if active >= 3 {
			return errors.New("demo mod: en fazla 3 ajan")
		}
		return nil
	}
	ok, _, denied := runConcurrentEnroll(s, 50, "h", lic)
	if ok != 3 || denied != 47 || s.agents != 3 {
		t.Fatalf("ok=%d denied=%d agents=%d; beklenen 3/47/3", ok, denied, s.agents)
	}
	// Reddedilen kayıtlar token hakkı harcamamalı (işlem geri alınır).
	if s.tokens["h"].used != 3 {
		t.Fatalf("used_count=%d, beklenen 3", s.tokens["h"].used)
	}
}

func TestReserveEnrollment_ExpiredOrUnknownToken(t *testing.T) {
	s := &fakeEnrollStore{tokens: map[string]*fakeToken{"old": {max: 10, exp: time.Now().Add(-time.Second)}}}
	for _, h := range []string{"old", "none"} {
		if err := reserveEnrollment(s, nil, h, time.Now(), "1", "h", "ip"); !errors.Is(err, errTokenSpent) {
			t.Errorf("%s: beklenen errTokenSpent, alınan %v", h, err)
		}
	}
}

// --- Kök -> ara -> yaprak zinciri, gerçek x509 + mTLS el sıkışması ---

func testCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *rsa.PrivateKey, inter bool) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(2 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if inter {
		tmpl.MaxPathLen, tmpl.MaxPathLenZero = 0, true
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
func pemKey(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// testServerCert ara CA ile imzalı sunucu sertifikası (zincir dosyası: yaprak+ara) üretir.
func testServerCert(t *testing.T, inter *x509.Certificate, interKey *rsa.PrivateKey) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, &key.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return append(pemCert(leaf), pemCert(inter)...), pemKey(key)
}

func TestChainRootIntermediateLeaf_mTLS(t *testing.T) {
	root, rootKey := testCA(t, "root", nil, nil, false)
	inter, interKey := testCA(t, "inter", root, rootKey, true)

	// Ajan sertifikası, üretimdeki imzalama koduyla (signAgentCert) ara CA'dan.
	agentKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	serial := big.NewInt(424242)
	leafDER, err := signAgentCert(inter, interKey, &agentKey.PublicKey, "agent-1", serial, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	if leaf.NotAfter.After(inter.NotAfter) {
		t.Fatal("yaprak geçerliliği ara CA bitişini aşmamalı")
	}

	// 1) Saf x509.Verify: kök güven çapası, ara CA ara sertifika.
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inters, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatalf("zincir doğrulanamadı: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: opts.KeyUsages}); err == nil {
		t.Fatal("ara CA olmadan yaprak kökle doğrulanmamalı")
	}

	// 2) Gerçek mTLS: sunucu auth.TLSConfig (ClientCAs=yalnızca kök), ajan RootCAs=kök.
	dir := t.TempDir()
	srvCrt, srvKey := testServerCert(t, inter, interKey)
	for name, data := range map[string][]byte{"ca.crt": pemCert(root), "server.crt": srvCrt, "server.key": srvKey} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var revoked atomic.Bool
	cfg, err := auth.TLSConfig(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"),
		func(s string) bool { return revoked.Load() && s == serial.String() })
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.TLS.PeerCertificates[0].SerialNumber.String())
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	get := func(chain ...*x509.Certificate) (string, error) {
		var certPEM []byte
		for _, c := range chain {
			certPEM = append(certPEM, pemCert(c)...)
		}
		pair, err := tls.X509KeyPair(certPEM, pemKey(agentKey))
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{pair}, RootCAs: roots, MinVersion: tls.VersionTLS13,
		}}}
		resp, err := client.Get(srv.URL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b := make([]byte, 64)
		n, _ := resp.Body.Read(b)
		return string(b[:n]), nil
	}

	if got, err := get(leaf, inter); err != nil || got != "424242" {
		t.Fatalf("yaprak+ara zinciriyle el sıkışma başarısız: got=%q err=%v", got, err)
	}
	if _, err := get(leaf); err == nil {
		t.Error("ara CA sunulmadan el sıkışma geçmemeli")
	}
	revoked.Store(true)
	if _, err := get(leaf, inter); err == nil {
		t.Error("iptal edilmiş yaprak zincirle bile kabul edilmemeli")
	}
	revoked.Store(false)

	// Başka bir kökten türeyen ara CA ile imzalı yaprak reddedilmeli.
	root2, root2Key := testCA(t, "root2", nil, nil, false)
	inter2, inter2Key := testCA(t, "inter2", root2, root2Key, true)
	rogueDER, _ := signAgentCert(inter2, inter2Key, &agentKey.PublicKey, "rogue", big.NewInt(7), time.Now())
	rogue, _ := x509.ParseCertificate(rogueDER)
	if _, err := get(rogue, inter2); err == nil {
		t.Error("yabancı kök zinciri kabul edilmemeli")
	}
}

func TestSignAgentCert_ClampedToIssuerExpiry(t *testing.T) {
	root, rootKey := testCA(t, "root", nil, nil, false)
	inter, interKey := testCA(t, "inter", root, rootKey, true)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	// İmzalayan CA 30 gün sonra bitiyormuş gibi: yaprak 365 gün değil, CA bitişine kadar.
	late := inter.NotAfter.Add(-30 * 24 * time.Hour)
	der, err := signAgentCert(inter, interKey, &k.PublicKey, "a", big.NewInt(1), late)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	if c.NotAfter.After(inter.NotAfter) {
		t.Fatalf("NotAfter %v ara CA bitişini %v aşıyor", c.NotAfter, inter.NotAfter)
	}
	if _, err := signAgentCert(inter, interKey, &k.PublicKey, "a", big.NewInt(1), inter.NotAfter.Add(time.Hour)); err == nil {
		t.Error("süresi dolmuş CA ile imzalamaya izin verilmemeli")
	}
}
