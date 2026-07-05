package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/cache"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/kerb"
	dlpldap "github.com/linuxdlp/server/internal/ldap"
	"github.com/linuxdlp/server/internal/secret"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

const (
	maxUsernameLen = 128
	maxPasswordLen = 72
)

type AuthHandler struct {
	db     *gorm.DB
	jwtMgr *auth.JWTManager
	redis  *cache.Client
	kerb   *kerb.Provider
}

func NewAuthHandler(db *gorm.DB, jwtMgr *auth.JWTManager, redis *cache.Client) *AuthHandler {
	return &AuthHandler{db: db, jwtMgr: jwtMgr, redis: redis}
}

func (h *AuthHandler) WithKerberos(p *kerb.Provider) *AuthHandler {
	h.kerb = p
	return h
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`

	Enc string `json:"enc,omitempty"`
}

func (h *AuthHandler) PublicKey(w http.ResponseWriter, r *http.Request) {
	pem, err := h.jwtMgr.PublicKeyPEM()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "anahtar alınamadı")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"public_key": pem, "alg": "RSA-OAEP-256"})
}

type loginResponse struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Role         string    `json:"role"`
	AuthMethod   string    `json:"auth_method"`
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	ip := auth.RealIP(r, nil)

	if auth.IsLockedOut(r.Context(), h.redis, ip) {
		writeError(w, http.StatusTooManyRequests, "çok fazla başarısız giriş, 15 dakika bekleyin")
		return
	}

	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek")
		return
	}

	if req.Enc != "" {
		ciphertext, err := base64.StdEncoding.DecodeString(req.Enc)
		if err != nil {
			writeError(w, http.StatusBadRequest, "geçersiz istek")
			return
		}
		plaintext, err := h.jwtMgr.DecryptOAEP(ciphertext)
		if err != nil {
			writeError(w, http.StatusBadRequest, "geçersiz istek")
			return
		}
		var dec struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(plaintext, &dec); err != nil {
			writeError(w, http.StatusBadRequest, "geçersiz istek")
			return
		}
		req.Username, req.Password = dec.Username, dec.Password
	}

	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "kullanıcı adı ve şifre gerekli")
		return
	}
	if len(req.Username) > maxUsernameLen || len(req.Password) > maxPasswordLen {
		writeError(w, http.StatusBadRequest, "kullanıcı adı veya şifre çok uzun")
		return
	}

	var user models.AdminUser
	localErr := h.db.Where("username = ? AND active = true", req.Username).First(&user).Error

	if localErr == nil {

		if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
			log.Warn().Str("username", req.Username).Str("ip", ip).Msg("başarısız yerel giriş")

			if ok, ldapUser := h.tryLDAPAuth(req.Username, req.Password); ok {
				auth.ClearLoginFailures(r.Context(), h.redis, ip)
				h.issueToken(w, r, ldapUser, "ldap")
				return
			}
			auth.RecordLoginFailure(r.Context(), h.redis, ip)
			writeError(w, http.StatusUnauthorized, "hatalı kullanıcı adı veya şifre")
			return
		}
		auth.ClearLoginFailures(r.Context(), h.redis, ip)
		h.issueToken(w, r, &user, "local")
		return
	}

	_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$dummydummydummydummydummyd"), []byte(req.Password))

	if ok, ldapUser := h.tryLDAPAuth(req.Username, req.Password); ok {
		auth.ClearLoginFailures(r.Context(), h.redis, ip)
		h.issueToken(w, r, ldapUser, "ldap")
		return
	}

	auth.RecordLoginFailure(r.Context(), h.redis, ip)
	log.Warn().Str("username", req.Username).Str("ip", ip).Msg("başarısız giriş denemesi")
	writeError(w, http.StatusUnauthorized, "hatalı kullanıcı adı veya şifre")
}

func (h *AuthHandler) tryLDAPAuth(username, password string) (bool, *models.AdminUser) {
	ldapCfg, err := loadLDAPConfig(h.db)
	if err != nil {
		return false, nil
	}

	client := dlpldap.New(*ldapCfg)
	ldapUser, err := client.AuthenticateUser(username, password)
	if err != nil {
		log.Debug().Err(err).Str("username", username).Msg("LDAP kimlik doğrulama başarısız")
		return false, nil
	}

	var user models.AdminUser
	err = h.db.Where("username = ?", ldapUser.Username).First(&user).Error
	if err == gorm.ErrRecordNotFound {
		dummyHash, _ := bcrypt.GenerateFromPassword([]byte("ldap-auth-only"), bcrypt.MinCost)
		user = models.AdminUser{
			Username:     ldapUser.Username,
			Email:        ldapUser.Email,
			PasswordHash: string(dummyHash),
			Role:         "viewer",
			Active:       true,
		}
		h.db.Create(&user)
		log.Info().Str("username", user.Username).Msg("LDAP kullanıcısı otomatik oluşturuldu")
	} else if err == nil {
		h.db.Model(&user).Updates(map[string]any{"email": ldapUser.Email, "active": true})
	}

	return true, &user
}

func (h *AuthHandler) issueToken(w http.ResponseWriter, r *http.Request, user *models.AdminUser, method string) {
	now := time.Now().UTC()
	h.db.Model(user).Update("last_login", now)

	accessToken, err := h.jwtMgr.GenerateAccessToken(user.ID, "admin", user.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token üretilemedi")
		return
	}
	refreshToken, err := h.jwtMgr.GenerateRefreshToken(user.ID, "admin")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token üretilemedi")
		return
	}

	log.Info().Str("username", user.Username).Str("method", method).Str("ip", extractIP(r)).Msg("başarılı giriş")

	writeAudit(h.db, "admin", user.ID, "auth.login", "session", "",
		extractIP(r), "giriş başarılı: method="+method)

	writeJSON(w, http.StatusOK, loginResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    now.Add(15 * time.Minute),
		Role:         user.Role,
		AuthMethod:   method,
	})
}

func (h *AuthHandler) KerberosLogin(w http.ResponseWriter, r *http.Request) {
	if h.kerb == nil || !h.kerb.Ready() {
		writeError(w, http.StatusServiceUnavailable, "Kerberos yapılandırılmamış")
		return
	}
	kt := h.kerb.Keytab()
	if kt == nil {
		writeError(w, http.StatusServiceUnavailable, "Kerberos keytab yüklü değil")
		return
	}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := goidentity.FromHTTPRequestContext(r)
		if id == nil || !id.Authenticated() {
			writeError(w, http.StatusUnauthorized, "Kerberos doğrulama başarısız")
			return
		}
		username := id.UserName()
		if username == "" {
			writeError(w, http.StatusUnauthorized, "Kerberos kullanıcı adı boş")
			return
		}

		var user models.AdminUser
		err := h.db.Where("username = ?", username).First(&user).Error
		if err == gorm.ErrRecordNotFound {
			dummyHash, _ := bcrypt.GenerateFromPassword([]byte("kerberos-sso-only"), bcrypt.MinCost)
			user = models.AdminUser{
				Username:     username,
				PasswordHash: string(dummyHash),
				Role:         "viewer",
				Active:       true,
			}
			if err := h.db.Create(&user).Error; err != nil {
				writeError(w, http.StatusInternalServerError, "kullanıcı oluşturulamadı")
				return
			}
			log.Info().Str("username", username).Msg("Kerberos kullanıcısı otomatik oluşturuldu")
		} else if err != nil {
			writeError(w, http.StatusInternalServerError, "dahili hata")
			return
		}
		if !user.Active {
			writeError(w, http.StatusForbidden, "hesap devre dışı")
			return
		}
		h.issueToken(w, r, &user, "kerberos")
	})

	spnego.SPNEGOKRB5Authenticate(inner, kt).ServeHTTP(w, r)
}

func (h *AuthHandler) KerberosStatus(w http.ResponseWriter, r *http.Request) {
	loaded := h.kerb != nil && h.kerb.Keytab() != nil
	ready := h.kerb != nil && h.kerb.Ready()
	source := ""
	if h.kerb != nil {
		source = h.kerb.Source()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"keytab_loaded": loaded,
		"ready":         ready,
		"source":        source,
	})
}

func (h *AuthHandler) UploadKeytab(w http.ResponseWriter, r *http.Request) {
	if h.kerb == nil {
		writeError(w, http.StatusServiceUnavailable, "Kerberos desteği devre dışı")
		return
	}
	var req struct {
		KeytabB64 string `json:"keytab_b64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.KeytabB64 == "" {
		writeError(w, http.StatusBadRequest, "keytab_b64 gerekli")
		return
	}

	if err := h.kerb.SetFromBase64(req.KeytabB64); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz keytab dosyası")
		return
	}

	h.upsertSetting("kerberos_keytab_b64", req.KeytabB64, true)

	caller := auth.GetClaims(r.Context())
	if caller != nil {
		writeAudit(h.db, "admin", caller.ActorID, "kerberos.keytab_upload", "settings", "",
			extractIP(r), "Kerberos keytab yüklendi")
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "keytab yüklendi"})
}

func (h *AuthHandler) upsertSetting(key, value string, encrypted bool) {
	if encrypted {
		value = secret.EncryptSecret(value)
	}
	var s models.AppSetting
	if err := h.db.Where("key = ?", key).First(&s).Error; err == gorm.ErrRecordNotFound {
		h.db.Create(&models.AppSetting{Key: key, Value: value, Encrypted: encrypted})
	} else {
		h.db.Model(&models.AppSetting{}).Where("key = ?", key).Update("value", value)
	}
}
