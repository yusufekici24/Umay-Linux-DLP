package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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

type EnrollmentHandler struct {
	db     *gorm.DB
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey
	licMgr *license.Manager
}

func NewEnrollmentHandler(db *gorm.DB, caCert *x509.Certificate, caKey *rsa.PrivateKey) *EnrollmentHandler {
	return &EnrollmentHandler{db: db, caCert: caCert, caKey: caKey}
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
		Token:       tokenStr,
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
	writeJSON(w, http.StatusCreated, t)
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

	var tok models.EnrollmentToken
	if err := h.db.Where("token = ?", req.Token).First(&tok).Error; err != nil {
		writeError(w, http.StatusUnauthorized, "geçersiz token")
		return
	}
	if !tok.IsValid() {
		writeError(w, http.StatusUnauthorized, "token süresi dolmuş veya kullanım limiti aşıldı")
		return
	}

	// Lisans denetimi: kapsam (ajan sayısı) dolmuşsa veya lisans süresi
	// geçmişse yeni ajan kaydı reddedilir; mevcut ajanlar etkilenmez.
	if h.licMgr != nil {
		var active int64
		h.db.Model(&models.Agent{}).Where("status <> ?", "revoked").Count(&active)
		if err := h.licMgr.EnrollCheck(active, time.Now()); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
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

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"LinuxDLP"},
			Country:      []string{"TR"},
		},
		NotBefore:             time.Now().UTC().Add(-1 * time.Minute),
		NotAfter:              time.Now().UTC().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, h.caCert, csr.PublicKey, h.caKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sertifika imzalanamadı")
		return
	}

	h.db.Model(&tok).UpdateColumn("used_count", gorm.Expr("used_count + 1"))

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.caCert.Raw})

	log.Info().Str("cn", cn).Str("ip", extractIP(r)).Msg("agent sertifikası imzalandı")
	writeAudit(h.db, "agent", cn, "enrollment.cert.issued", "certificate", serial.String(),
		extractIP(r), "sertifika imzalandı: cn="+cn)

	writeJSON(w, http.StatusOK, map[string]string{
		"cert":    string(certPEM),
		"ca_cert": string(caCertPEM),
	})
}
