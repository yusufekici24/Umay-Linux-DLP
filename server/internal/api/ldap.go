package api

import (
	"encoding/json"
	"net/http"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	dlpldap "github.com/linuxdlp/server/internal/ldap"
	"github.com/linuxdlp/server/internal/secret"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

type LDAPHandler struct {
	db      *gorm.DB
	ldapCfg func() (*dlpldap.Config, error)
	guard   *auth.Guard
}

func (h *LDAPHandler) WithGuard(g *auth.Guard) *LDAPHandler {
	h.guard = g
	return h
}

func NewLDAPHandler(db *gorm.DB) *LDAPHandler {
	return &LDAPHandler{
		db: db,
		ldapCfg: func() (*dlpldap.Config, error) {
			return loadLDAPConfig(db)
		},
	}
}

func (h *LDAPHandler) Test(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.ldapCfg()
	if err != nil {
		writeError(w, http.StatusBadRequest, "LDAP yapılandırması eksik: "+err.Error())
		return
	}

	client := dlpldap.New(*cfg)
	if err := client.TestConnection(); err != nil {
		writeError(w, http.StatusBadGateway, "LDAP bağlantısı başarısız: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *LDAPHandler) SearchUsers(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.ldapCfg()
	if err != nil {
		writeError(w, http.StatusBadRequest, "LDAP yapılandırması eksik")
		return
	}

	q := r.URL.Query().Get("q")
	client := dlpldap.New(*cfg)
	users, err := client.ListUsers(q, 100)
	if err != nil {
		writeError(w, http.StatusBadGateway, "LDAP arama hatası: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

type importUserRequest struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

func (h *LDAPHandler) ImportUser(w http.ResponseWriter, r *http.Request) {
	var req importUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !isValidUsername(req.Username) {
		writeError(w, http.StatusBadRequest, "geçersiz kullanıcı adı")
		return
	}
	if !roleExists(h.db, req.Role) {
		req.Role = "viewer"
	}

	cfg, err := h.ldapCfg()
	if err != nil {
		writeError(w, http.StatusBadRequest, "LDAP yapılandırması eksik")
		return
	}

	client := dlpldap.New(*cfg)
	ldapUser, err := client.SearchUser(req.Username)
	if err != nil {
		writeError(w, http.StatusNotFound, "LDAP kullanıcısı bulunamadı: "+err.Error())
		return
	}

	var existing models.AdminUser
	err = h.db.Where("username = ?", ldapUser.Username).First(&existing).Error
	if err == nil {
		if existing.AuthSource != models.AuthSourceLDAP {
			writeError(w, http.StatusConflict, "aynı adlı yerel hesap var; LDAP'a çevrilemez")
			return
		}
		h.guard.Invalidate(existing.ID)
		h.db.Model(&existing).Updates(map[string]any{
			"role":   req.Role,
			"email":  ldapUser.Email,
			"active": true,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"action": "updated",
			"user":   toUserResponse(existing),
		})
		return
	}

	dummyHash := unusableHash()
	user := models.AdminUser{
		Username:     ldapUser.Username,
		Email:        ldapUser.Email,
		PasswordHash: dummyHash,
		Role:         req.Role,
		Active:       true,
		AuthSource:   models.AuthSourceLDAP,
	}
	if err := h.db.Create(&user).Error; err != nil {
		writeError(w, http.StatusConflict, "kullanıcı oluşturulamadı")
		return
	}

	log.Info().Str("username", user.Username).Str("role", user.Role).Msg("LDAP kullanıcısı içe aktarıldı")
	writeJSON(w, http.StatusCreated, map[string]any{
		"action": "created",
		"user":   toUserResponse(user),
	})
}

type syncGroupRequest struct {
	Mappings []struct {
		LDAPGroup string `json:"ldap_group"`
		Role      string `json:"role"`
	} `json:"mappings"`
}

func (h *LDAPHandler) SyncGroups(w http.ResponseWriter, r *http.Request) {
	var req syncGroupRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Mappings) > 500 {
		writeError(w, http.StatusBadRequest, "çok fazla eşleme (en fazla 500)")
		return
	}

	mapping, _ := json.Marshal(req.Mappings)
	h.db.Save(&models.AppSetting{Key: "ldap_group_role_mapping", Value: string(mapping)})

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func loadLDAPConfig(db *gorm.DB) (*dlpldap.Config, error) {
	settings := make(map[string]string)
	var rows []models.AppSetting
	db.Where("key LIKE 'ldap_%'").Find(&rows)
	for _, r := range rows {
		settings[r.Key] = r.Value
	}

	if settings["ldap_enabled"] != "true" {
		return nil, errLDAPDisabled
	}
	if settings["ldap_url"] == "" {
		return nil, errLDAPNotConfigured
	}

	return &dlpldap.Config{
		URL:          settings["ldap_url"],
		BindDN:       settings["ldap_bind_dn"],
		BindPassword: secret.DecryptSecret(settings["ldap_bind_password"]),
		BaseDN:       settings["ldap_base_dn"],
		UserFilter:   settings["ldap_user_filter"],
		GroupFilter:  settings["ldap_group_filter"],
		AttrUsername: orDefault(settings["ldap_attr_username"], "sAMAccountName"),
		AttrEmail:    orDefault(settings["ldap_attr_email"], "mail"),
		AttrDisplay:  orDefault(settings["ldap_attr_display_name"], "displayName"),
		UseTLS:       settings["ldap_tls"] == "true",
	}, nil
}

type ldapError string

func (e ldapError) Error() string { return string(e) }

const (
	errLDAPDisabled      ldapError = "LDAP entegrasyonu etkin değil (ldap_enabled=false)"
	errLDAPNotConfigured ldapError = "LDAP URL yapılandırılmamış"
)

func orDefault(val, def string) string {
	if val == "" {
		return def
	}
	return val
}
