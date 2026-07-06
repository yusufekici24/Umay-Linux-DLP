package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/license"
	"gorm.io/gorm"
)

// LicenseHandler lisans durumunu sunar ve panelden lisans dosyası
// yüklenmesini sağlar.
type LicenseHandler struct {
	db  *gorm.DB
	mgr *license.Manager
}

func NewLicenseHandler(db *gorm.DB, mgr *license.Manager) *LicenseHandler {
	return &LicenseHandler{db: db, mgr: mgr}
}

// Status GET /api/v1/license — lisans durumu + anlık ajan kullanımı.
func (h *LicenseHandler) Status(w http.ResponseWriter, r *http.Request) {
	st := h.mgr.StatusNow(time.Now())
	var active int64
	h.db.Model(&models.Agent{}).Where("status <> ?", "revoked").Count(&active)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      st.Status,
		"customer":    st.Customer,
		"license_id":  st.LicenseID,
		"expires_at":  st.ExpiresAt,
		"max_agents":  st.MaxAgents,
		"detail":      st.Detail,
		"used_agents": active,
	})
}

// Upload POST /api/v1/license — gövdedeki .lic içeriğini doğrulayıp diske
// yazar ve yeniden yükler. Yalnızca admin.
func (h *LicenseHandler) Upload(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())

	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "lisans dosyası içeriği okunamadı")
		return
	}

	// Diske yazmadan ÖNCE doğrula: bozuk/yanlış dosya mevcut geçerli
	// lisansın üzerine yazılmasın.
	pub, err := license.PublicKey()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable,
			"sunucuya lisans public key gömülü değil — bu derleme lisans kabul edemez")
		return
	}
	lic, err := license.Decode(raw, pub)
	if err != nil {
		writeError(w, http.StatusBadRequest, "lisans doğrulanamadı: "+err.Error())
		return
	}

	path := h.mgr.Path()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		writeError(w, http.StatusInternalServerError, "lisans dizini oluşturulamadı: "+err.Error())
		return
	}
	if err := os.WriteFile(path, raw, 0640); err != nil {
		writeError(w, http.StatusInternalServerError,
			"lisans dosyası yazılamadı ("+path+"): "+err.Error()+" — dosyayı elle bu yola kopyalayabilirsiniz")
		return
	}
	if err := h.mgr.Reload(); err != nil {
		writeError(w, http.StatusInternalServerError, "lisans yeniden yüklenemedi: "+err.Error())
		return
	}

	writeAudit(h.db, "admin", caller.ActorID, "license.upload", "license", lic.LicenseID,
		extractIP(r), "lisans yüklendi: "+lic.Customer)
	h.Status(w, r)
}
