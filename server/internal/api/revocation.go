package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/revoke"
	"gorm.io/gorm"
)

// RevocationHandler, ajan sertifikalarının iptal (CRL) yönetimini sağlar.
type RevocationHandler struct {
	db    *gorm.DB
	store *revoke.Store
}

func NewRevocationHandler(db *gorm.DB, store *revoke.Store) *RevocationHandler {
	return &RevocationHandler{db: db, store: store}
}

// Revoke, bir ajanın sertifikasını iptal eder. POST /api/v1/agents/{id}/revoke
// İptalden sonra ajanın mTLS bağlantıları (8443) el sıkışmada reddedilir.
func (h *RevocationHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())
	id := r.PathValue("id")

	var agent models.Agent
	if err := h.db.Where("id = ?", id).First(&agent).Error; err != nil {
		writeError(w, http.StatusNotFound, "ajan bulunamadı")
		return
	}
	if agent.CertSerial == "" {
		writeError(w, http.StatusBadRequest, "ajanın sertifika seri numarası yok (henüz mTLS ile bağlanmamış)")
		return
	}

	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	rc := models.RevokedCert{
		Serial:    agent.CertSerial,
		AgentID:   agent.ID,
		Hostname:  agent.Hostname,
		Reason:    body.Reason,
		RevokedBy: caller.ActorID,
		RevokedAt: time.Now().UTC(),
	}
	if err := h.store.Revoke(rc); err != nil {
		writeError(w, http.StatusInternalServerError, "sertifika iptal edilemedi")
		return
	}
	h.db.Model(&models.Agent{}).Where("id = ?", agent.ID).Update("status", "revoked")

	writeAudit(h.db, "admin", caller.ActorID, "agent.cert.revoke", "certificate", agent.CertSerial,
		extractIP(r), "ajan sertifikası iptal edildi: "+agent.Hostname+" ("+body.Reason+")")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "serial": agent.CertSerial})
}

// Unrevoke, iptali geri alır. POST /api/v1/agents/{id}/unrevoke
func (h *RevocationHandler) Unrevoke(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())
	id := r.PathValue("id")

	var agent models.Agent
	if err := h.db.Where("id = ?", id).First(&agent).Error; err != nil {
		writeError(w, http.StatusNotFound, "ajan bulunamadı")
		return
	}
	if err := h.store.Unrevoke(agent.CertSerial); err != nil {
		writeError(w, http.StatusInternalServerError, "iptal geri alınamadı")
		return
	}
	h.db.Model(&models.Agent{}).Where("id = ?", agent.ID).Update("status", "inactive")

	writeAudit(h.db, "admin", caller.ActorID, "agent.cert.unrevoke", "certificate", agent.CertSerial,
		extractIP(r), "ajan sertifikası iptali geri alındı: "+agent.Hostname)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ListRevoked, iptal edilen sertifikaları listeler. GET /api/v1/agents/revoked
func (h *RevocationHandler) ListRevoked(w http.ResponseWriter, r *http.Request) {
	rows, err := h.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

// ServeCRL, CA ile imzalı X.509 CRL dosyasını sunar. GET /api/v1/crl.pem
func (h *RevocationHandler) ServeCRL(w http.ResponseWriter, r *http.Request) {
	data, err := h.store.CRLBytes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CRL üretilemedi")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", "attachment; filename=\"dlp-crl.pem\"")
	_, _ = w.Write(data)
}
