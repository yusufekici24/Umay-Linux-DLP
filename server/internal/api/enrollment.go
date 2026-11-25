package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/license"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// EnrollmentHandler: caCert/caKey sertifikayı İMZALAYAN CA'dır (ara CA kurulumunda
// ara CA). rootCert ajanların güvendiği kök CA'dır; ara CA kullanılıyorsa
// ajana verilen sertifika zinciri yaprak+ara CA olur.
type EnrollmentHandler struct {
	db       *gorm.DB
	caCert   *x509.Certificate
	caKey    *rsa.PrivateKey
	rootCert *x509.Certificate
	licMgr   *license.Manager
}

func NewEnrollmentHandler(db *gorm.DB, caCert *x509.Certificate, caKey *rsa.PrivateKey) *EnrollmentHandler {
	return &EnrollmentHandler{db: db, caCert: caCert, caKey: caKey}
}

// WithRoot ajanların güvendiği kök CA'yı bağlar (imzalayan ara CA ise). Verilmezse
// imzalayan CA aynı zamanda köktür (eski kurulum).
func (h *EnrollmentHandler) WithRoot(root *x509.Certificate) *EnrollmentHandler {
	h.rootCert = root
	return h
}

// WithLicense lisans yöneticisini bağlar; bağlıysa Enroll ajan limiti ve
// lisans süresini denetler.
func (h *EnrollmentHandler) WithLicense(mgr *license.Manager) *EnrollmentHandler {
	h.licMgr = mgr
	return h
}

func (h *EnrollmentHandler) CreateToken(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())

	var req struct {
		Description string `json:"description"`
		MaxUses     int    `json:"max_uses"`
		ExpiresInH  int    `json:"expires_in_hours"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	desc, ok := validOptionalText(req.Description, 256)
	if !ok {
		writeError(w, http.StatusBadRequest, "açıklama çok uzun (en fazla 256 karakter)")
		return
	}
	if overResourceCap(h.db, &models.EnrollmentToken{}, maxEnrollTokens) {
		writeError(w, http.StatusConflict, "enrollment token sayısı üst sınıra ulaştı; eskilerini silin")
		return
	}

	maxUses := req.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}
	if maxUses > 10000 {
		maxUses = 10000
	}
	expiresInH := req.ExpiresInH
	if expiresInH <= 0 {
		expiresInH = 24
	}
	if expiresInH > 8760 { // en fazla 1 yıl
		expiresInH = 8760
	}

	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		writeError(w, http.StatusInternalServerError, "token üretilemedi")
		return
	}

	tokenStr := fmt.Sprintf("%x", rawToken)

	t := models.EnrollmentToken{
		Token:       models.HashEnrollmentToken(tokenStr),
		Hashed:      true,
		Description: desc,
		MaxUses:     maxUses,
		ExpiresAt:   time.Now().UTC().Add(time.Duration(expiresInH) * time.Hour),
		CreatedBy:   caller.ActorID,
	}
	if err := h.db.Create(&t).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "token kaydedilemedi")
		return
	}

	writeAudit(h.db, "admin", caller.ActorID, "enrollment.token.create", "enrollment_token", t.ID,
		extractIP(r), "enrollment token oluşturuldu")
	// Ham token yalnızca burada, bir kez döner; DB'de yalnızca özeti vardır.
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": t.ID, "token": tokenStr, "description": t.Description,
		"max_uses": t.MaxUses, "used_count": t.UsedCount,
		"expires_at": t.ExpiresAt, "created_by": t.CreatedBy, "created_at": t.CreatedAt,
	})
}

func (h *EnrollmentHandler) ListTokens(w http.ResponseWriter, r *http.Request) {
	var tokens []models.EnrollmentToken
	if err := h.db.Order("created_at DESC").Find(&tokens).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (h *EnrollmentHandler) DeleteToken(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())
	id := r.PathValue("id")

	if err := h.db.Delete(&models.EnrollmentToken{}, "id = ?", id).Error; err != nil {
		writeError(w, http.StatusNotFound, "token bulunamadı")
		return
	}

	writeAudit(h.db, "admin", caller.ActorID, "enrollment.token.delete", "enrollment_token", id,
		extractIP(r), "enrollment token silindi")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

var errTokenSpent = errors.New("token süresi dolmuş veya kullanım limiti aşıldı")

// enrollDenied lisans gibi "izin yok" (403) nedenlerini token hatalarından ayırır.
type enrollDenied struct{ error }

// enrollTx tek bir kilitli işlem içindeki depo adımlarıdır.
type enrollTx interface {
	// ConsumeToken kullanım hakkını TEK atomik UPDATE ile düşer; hak yoksa false.
	ConsumeToken(tokenHash string, now time.Time) (bool, error)
	CountAgents() (int64, error)
	// CreatePlaceholder sertifika seri numarası için "enrolled" ajan satırı açar;
	// ajan sayacı kayıt tamamlanmadan da dolu görünür (lisans yarışı kapanır).
	CreatePlaceholder(serial, cn, ip string, now time.Time) error
}

type enrollStore interface {
	Atomic(fn func(enrollTx) error) error
}

// reserveEnrollment token kullanımı + lisans sınırı + ajan satırı rezervasyonunu
// tek kilit/işlem altında yapar: aynı anda N kayıt gelse de sınır aşılamaz.
func reserveEnrollment(st enrollStore, licCheck func(active int64) error, tokenHash string, now time.Time, serial, cn, ip string) error {
	return st.Atomic(func(tx enrollTx) error {
		ok, err := tx.ConsumeToken(tokenHash, now)
		if err != nil {
			return err
		}
		if !ok {
			return errTokenSpent
		}
		if licCheck != nil {
			n, err := tx.CountAgents()
			if err != nil {
				return err
			}
			if err := licCheck(n); err != nil {
				return enrollDenied{err} // işlem geri alınır, token hakkı harcanmaz
			}
		}
		return tx.CreatePlaceholder(serial, cn, ip, now)
	})
}

// enrollLockKey ajan kaydı için pg_advisory_xact_lock anahtarı.
const enrollLockKey = 7301001

type gormEnrollStore struct{ db *gorm.DB }

func (s gormEnrollStore) Atomic(fn func(enrollTx) error) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", enrollLockKey).Error; err != nil {
			return err
		}
		return fn(gormEnrollTx{tx})
	})
}

type gormEnrollTx struct{ tx *gorm.DB }

// consumeTokenSQL: sınır + süre kontrolü ve artış tek ifadede.
const consumeTokenSQL = "UPDATE enrollment_tokens SET used_count = used_count + 1 " +
	"WHERE token = ? AND (max_uses < 0 OR used_count < max_uses) AND expires_at > ?"

func (t gormEnrollTx) ConsumeToken(hash string, now time.Time) (bool, error) {
	res := t.tx.Exec(consumeTokenSQL, hash, now)
	return res.RowsAffected == 1, res.Error
}

func (t gormEnrollTx) CountAgents() (n int64, err error) {
	err = t.tx.Model(&models.Agent{}).Where("status <> ?", "revoked").Count(&n).Error
	return
}

func (t gormEnrollTx) CreatePlaceholder(serial, cn, ip string, now time.Time) error {
	return t.tx.Create(&models.Agent{
		Hostname: cn, IPAddress: ip, CertSerial: serial, Status: AgentStatusEnrolled, LastSeen: now,
	}).Error
}

// signAgentCert istemci sertifikası imzalar; geçerlilik imzalayan CA'nın
// bitişini aşamaz (aksi halde zincir doğrulaması erken çöker).
func signAgentCert(issuer *x509.Certificate, key *rsa.PrivateKey, pub any, cn string, serial *big.Int, now time.Time) ([]byte, error) {
	notBefore := now.UTC().Add(-1 * time.Minute)
	notAfter := now.UTC().Add(365 * 24 * time.Hour)
	if notAfter.After(issuer.NotAfter) {
		notAfter = issuer.NotAfter
	}
	if !notAfter.After(notBefore) {
		return nil, errors.New("imzalayan CA süresi dolmuş")
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"LinuxDLP"},
			Country:      []string{"TR"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	return x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, key)
}

func (h *EnrollmentHandler) Enroll(w http.ResponseWriter, r *http.Request) {
	if h.caKey == nil || h.caCert == nil {
		writeError(w, http.StatusServiceUnavailable, "enrollment devre dışı: CA anahtarı yapılandırılmamış")
		return
	}

	var req struct {
		Token    string `json:"token"`
		CSR      string `json:"csr"`
		Hostname string `json:"hostname"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Token == "" || req.CSR == "" {
		writeError(w, http.StatusBadRequest, "token ve csr alanları zorunlu")
		return
	}
	if len(req.Hostname) > 253 {
		writeError(w, http.StatusBadRequest, "hostname çok uzun")
		return
	}

	tokHash := models.HashEnrollmentToken(req.Token)
	var tok models.EnrollmentToken
	if err := h.db.Where("token = ?", tokHash).First(&tok).Error; err != nil || !tok.TokenMatches(req.Token) {
		writeError(w, http.StatusUnauthorized, "geçersiz token")
		return
	}

	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		writeError(w, http.StatusBadRequest, "geçersiz CSR formatı")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "CSR parse hatası: "+err.Error())
		return
	}
	if err := csr.CheckSignature(); err != nil {
		writeError(w, http.StatusBadRequest, "CSR imzası geçersiz")
		return
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "seri numarası üretilemedi")
		return
	}

	cn := csr.Subject.CommonName
	if cn == "" {
		cn = req.Hostname
	}
	if cn == "" {
		cn = "unknown"
	}

	// Token hakkı, lisans sınırı (ajan sayısı/süre) ve ajan satırı tek kilit
	// altında; mevcut ajanlar etkilenmez.
	var licCheck func(int64) error
	if h.licMgr != nil {
		licCheck = func(active int64) error { return h.licMgr.EnrollCheck(active, time.Now()) }
	}
	now := time.Now().UTC()
	if err := reserveEnrollment(gormEnrollStore{h.db}, licCheck, tokHash, now, serial.String(), cn, extractIP(r)); err != nil {
		var denied enrollDenied
		switch {
		case errors.Is(err, errTokenSpent):
			writeError(w, http.StatusUnauthorized, err.Error())
		case errors.As(err, &denied):
			writeError(w, http.StatusForbidden, denied.Error())
		default:
			log.Error().Err(err).Msg("enrollment rezervasyonu başarısız")
			writeError(w, http.StatusInternalServerError, "dahili hata")
		}
		return
	}

	certDER, err := signAgentCert(h.caCert, h.caKey, csr.PublicKey, cn, serial, now)
	if err != nil {
		h.db.Where("cert_serial = ? AND status = ?", serial.String(), AgentStatusEnrolled).Delete(&models.Agent{})
		writeError(w, http.StatusInternalServerError, "sertifika imzalanamadı")
		return
	}

	// Ara CA kullanılıyorsa yaprak + ara CA zinciri döner: ajan agent.crt'yi
	// LoadX509KeyPair ile yükleyip tüm zinciri sunar, sunucu kökle doğrular.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	root := h.rootCert
	if root == nil {
		root = h.caCert
	}
	if !root.Equal(h.caCert) {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.caCert.Raw})...)
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})

	log.Info().Str("cn", cn).Str("ip", extractIP(r)).Msg("agent sertifikası imzalandı")
	writeAudit(h.db, "agent", cn, "enrollment.cert.issued", "certificate", serial.String(),
		extractIP(r), "sertifika imzalandı: cn="+cn)

	writeJSON(w, http.StatusOK, map[string]string{
		"cert":    string(certPEM),
		"ca_cert": string(caCertPEM),
		// Kontrol imza anahtarının public kısmı: ajan ilk kayıtta sabitler (TOFU, O12).
		"control_pub": ControlPublicKeyB64(),
	})
}
