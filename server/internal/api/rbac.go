package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"gorm.io/gorm"
)

type screenDef struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

var managedScreens = []screenDef{
	{"dashboard", "Panel"},
	{"events", "Olaylar"},
	{"alerts", "Alarmlar"},
	{"agents", "Ajanlar"},
	{"groups", "Gruplar"},
	{"policies", "Politikalar"},
	{"fingerprints", "Parmak İzleri"},
	{"rollouts", "Güncellemeler"},
	{"reports", "Raporlar"},
	{"system", "Sistem Sağlığı"},
}

// performance ekranı adminOnly: OpenSearch shard/disk/heap ve veritabanı iç
// durumunu açtığı için yetki gruplarına dağıtılmaz.

var adminOnlyScreens = []string{"search", "users", "settings", "performance"}

var roleNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)

func managedScreenKeys() []string {
	keys := make([]string, 0, len(managedScreens))
	for _, s := range managedScreens {
		keys = append(keys, s.Key)
	}
	return keys
}

type RBACHandler struct {
	db *gorm.DB
}

func NewRBACHandler(db *gorm.DB) *RBACHandler {
	return &RBACHandler{db: db}
}

// ScreensForRole auth.RequirePermission için rolün ekranlarını döndürür.
func (h *RBACHandler) ScreensForRole(role string) []string { return h.screensForRole(role) }

func (h *RBACHandler) screensForRole(role string) []string {
	if role == "admin" {
		out := append([]string{}, managedScreenKeys()...)
		return append(out, adminOnlyScreens...)
	}
	var rec models.AdminRole
	if err := h.db.First(&rec, "name = ?", role).Error; err != nil {
		return []string{}
	}
	var screens []string
	_ = json.Unmarshal(rec.Screens, &screens)
	valid := map[string]bool{}
	for _, k := range managedScreenKeys() {
		valid[k] = true
	}
	out := []string{}
	for _, s := range screens {
		if valid[s] {
			out = append(out, s)
		}
	}
	return out
}

func (h *RBACHandler) Me(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "kimlik doğrulama gerekli")
		return
	}
	username := claims.ActorID
	var user models.AdminUser
	if err := h.db.Select("username", "mfa_enabled", "auth_source").First(&user, "id = ?", claims.ActorID).Error; err == nil {
		username = user.Username
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":            claims.ActorID,
		"username":           username,
		"role":               claims.Role,
		"screens":            h.screensForRole(claims.Role),
		"mfa_enabled":        user.MFAEnabled,
		"auth_source":        user.AuthSource,
		"mfa_setup_required": claims.MFASetup,
	})
}

type roleView struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Screens     []string `json:"screens"`
	System      bool     `json:"system"`
	UserCount   int64    `json:"user_count"`
}

func (h *RBACHandler) ListRoles(w http.ResponseWriter, r *http.Request) {
	var roles []models.AdminRole
	if err := h.db.Order("system DESC, name").Find(&roles).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	out := make([]roleView, 0, len(roles))
	for _, rec := range roles {
		var screens []string
		_ = json.Unmarshal(rec.Screens, &screens)
		if screens == nil {
			screens = []string{}
		}
		var count int64
		h.db.Model(&models.AdminUser{}).Where("role = ?", rec.Name).Count(&count)
		out = append(out, roleView{
			Name: rec.Name, Description: rec.Description, Screens: screens, System: rec.System, UserCount: count,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"managed_screens":    managedScreens,
		"admin_only_screens": adminOnlyScreens,
		"roles":              out,
	})
}

type roleRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Screens     []string `json:"screens"`
}

func (h *RBACHandler) cleanScreens(in []string) json.RawMessage {
	valid := map[string]bool{}
	for _, k := range managedScreenKeys() {
		valid[k] = true
	}
	out := []string{}
	for _, s := range in {
		if valid[s] {
			out = append(out, s)
		}
	}
	data, _ := json.Marshal(out)
	return data
}

func (h *RBACHandler) CreateRole(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	var req roleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	if !roleNameRe.MatchString(req.Name) {
		writeError(w, http.StatusBadRequest, "geçersiz grup adı (küçük harf, rakam, - _ ; 2-32 karakter)")
		return
	}
	if req.Name == "admin" {
		writeError(w, http.StatusConflict, "bu ad ayrılmış")
		return
	}
	desc, ok := validOptionalText(req.Description, 512)
	if !ok {
		writeError(w, http.StatusBadRequest, "açıklama çok uzun (en fazla 512 karakter)")
		return
	}
	if overResourceCap(h.db, &models.AdminRole{}, maxRoles) {
		writeError(w, http.StatusConflict, "yetki grubu sayısı üst sınıra ulaştı")
		return
	}
	role := models.AdminRole{
		Name: req.Name, Description: desc, Screens: h.cleanScreens(req.Screens), System: false,
	}
	if err := h.db.Create(&role).Error; err != nil {
		writeError(w, http.StatusConflict, "grup oluşturulamadı (ad benzersiz olmalı)")
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "rbac.role_create", "role", req.Name, extractIP(r), "yetki grubu oluşturuldu: "+req.Name)
	writeJSON(w, http.StatusCreated, map[string]string{"status": "ok"})
}

func (h *RBACHandler) UpdateRole(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	name := r.PathValue("name")
	var role models.AdminRole
	if err := h.db.First(&role, "name = ?", name).Error; err != nil {
		writeError(w, http.StatusNotFound, "grup bulunamadı")
		return
	}
	var req roleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	desc, ok := validOptionalText(req.Description, 512)
	if !ok {
		writeError(w, http.StatusBadRequest, "açıklama çok uzun (en fazla 512 karakter)")
		return
	}
	updates := map[string]any{
		"description": desc,
		"screens":     h.cleanScreens(req.Screens),
	}
	h.db.Model(&role).Updates(updates)
	writeAudit(h.db, "admin", claims.ActorID, "rbac.role_update", "role", name, extractIP(r), "yetki grubu güncellendi: "+name)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *RBACHandler) DeleteRole(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	name := r.PathValue("name")
	var role models.AdminRole
	if err := h.db.First(&role, "name = ?", name).Error; err != nil {
		writeError(w, http.StatusNotFound, "grup bulunamadı")
		return
	}
	if role.System {
		writeError(w, http.StatusForbidden, "yerleşik grup silinemez")
		return
	}
	var count int64
	h.db.Model(&models.AdminUser{}).Where("role = ?", name).Count(&count)
	if count > 0 {
		writeError(w, http.StatusConflict, "bu gruba atanmış kullanıcılar var; önce onları başka gruba taşıyın")
		return
	}
	h.db.Delete(&role)
	writeAudit(h.db, "admin", claims.ActorID, "rbac.role_delete", "role", name, extractIP(r), "yetki grubu silindi: "+name)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
