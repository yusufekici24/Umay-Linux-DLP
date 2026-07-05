// Package revoke, iptal edilen ajan sertifikalarının (CRL) bellekte hızlı
// sorgulanabilir bir kopyasını tutar ve CA ile imzalı bir X.509 CRL dosyası
// üretir. mTLS el sıkışmasında her bağlantının seri numarası IsRevoked ile
// kontrol edilir (gerçek-zamanlı iptal — periyodik CRL çekmekten güçlüdür).
package revoke

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"sync"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

type Store struct {
	db      *gorm.DB
	mu      sync.RWMutex
	set     map[string]bool
	caCert  *x509.Certificate
	caKey   *rsa.PrivateKey
	crlPath string
	crlNum  int64
}

// NewStore, iptal listesini DB'den belleğe yükler. caCert/caKey verilirse
// imzalı CRL dosyası üretilebilir (nil olabilir — yalnızca handshake kontrolü).
func NewStore(db *gorm.DB, caCert *x509.Certificate, caKey *rsa.PrivateKey, crlPath string) (*Store, error) {
	s := &Store{
		db:      db,
		set:     make(map[string]bool),
		caCert:  caCert,
		caKey:   caKey,
		crlPath: crlPath,
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload, belleği DB'den tazeler.
func (s *Store) Reload() error {
	var rows []models.RevokedCert
	if err := s.db.Find(&rows).Error; err != nil {
		return err
	}
	set := make(map[string]bool, len(rows))
	for _, r := range rows {
		set[r.Serial] = true
	}
	s.mu.Lock()
	s.set = set
	s.mu.Unlock()
	return nil
}

// IsRevoked, verilen seri numarasının iptal edilip edilmediğini O(1) söyler.
// mTLS VerifyPeerCertificate içinden çağrılır; kilit yalnızca okuma için tutulur.
func (s *Store) IsRevoked(serial string) bool {
	if serial == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.set[serial]
}

// Revoke, bir sertifikayı iptal eder (DB + bellek) ve CRL dosyasını yeniler.
func (s *Store) Revoke(rc models.RevokedCert) error {
	if rc.RevokedAt.IsZero() {
		rc.RevokedAt = time.Now().UTC()
	}
	// upsert
	if err := s.db.Where("serial = ?", rc.Serial).
		Assign(rc).FirstOrCreate(&models.RevokedCert{Serial: rc.Serial}).Error; err != nil {
		return err
	}
	s.mu.Lock()
	s.set[rc.Serial] = true
	s.mu.Unlock()
	s.regenerateCRL()
	return nil
}

// Unrevoke, iptali geri alır (sertifika hâlâ geçerliyse yeniden kabul edilir).
func (s *Store) Unrevoke(serial string) error {
	if err := s.db.Where("serial = ?", serial).Delete(&models.RevokedCert{}).Error; err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.set, serial)
	s.mu.Unlock()
	s.regenerateCRL()
	return nil
}

// List, iptal kayıtlarını döner.
func (s *Store) List() ([]models.RevokedCert, error) {
	var rows []models.RevokedCert
	err := s.db.Order("revoked_at DESC").Find(&rows).Error
	return rows, err
}

// CRLBytes, imzalı CRL dosyasının PEM içeriğini döner (yoksa üretir).
func (s *Store) CRLBytes() ([]byte, error) {
	if data, err := os.ReadFile(s.crlPath); err == nil {
		return data, nil
	}
	s.regenerateCRL()
	return os.ReadFile(s.crlPath)
}

// regenerateCRL, CA ile imzalı X.509 CRL'i üretip crlPath'e yazar.
func (s *Store) regenerateCRL() {
	if s.caCert == nil || s.caKey == nil || s.crlPath == "" {
		return
	}
	rows, err := s.List()
	if err != nil {
		log.Warn().Err(err).Msg("CRL üretimi için iptal listesi okunamadı")
		return
	}

	entries := make([]x509.RevocationListEntry, 0, len(rows))
	for _, r := range rows {
		serial, ok := new(big.Int).SetString(r.Serial, 10)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: r.RevokedAt,
		})
	}

	s.crlNum++
	tmpl := &x509.RevocationList{
		RevokedCertificateEntries: entries,
		Number:                    big.NewInt(s.crlNum),
		ThisUpdate:                time.Now().UTC(),
		NextUpdate:                time.Now().UTC().Add(24 * time.Hour),
	}

	der, err := x509.CreateRevocationList(rand.Reader, tmpl, s.caCert, s.caKey)
	if err != nil {
		log.Warn().Err(err).Msg("CRL imzalanamadı")
		return
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	tmp := s.crlPath + ".tmp"
	if err := os.WriteFile(tmp, pemData, 0o644); err != nil {
		log.Warn().Err(err).Str("path", s.crlPath).Msg("CRL dosyası yazılamadı")
		return
	}
	_ = os.Rename(tmp, s.crlPath)
	log.Info().Int("revoked", len(entries)).Str("path", s.crlPath).Msg("CRL güncellendi")
}
