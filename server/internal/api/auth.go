package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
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
	// limiter kullanıcı adı başına başarısız deneme sayacı (IP kilidine ek).
	limiter *auth.UserLimiter
}

func NewAuthHandler(db *gorm.DB, jwtMgr *auth.JWTManager, redis *cache.Client) *AuthHandler {
	h := &AuthHandler{db: db, jwtMgr: jwtMgr, redis: redis}
	if redis != nil { // nil *cache.Client'ı arayüze koymak nil-olmayan arayüz üretir
		h.limiter = auth.NewUserLimiter(redis)
	} else {
		h.limiter = auth.NewUserLimiter(nil)
	}
	return h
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
	// Refresh token JSON'da dönmez; yalnızca HttpOnly cookie'dedir (O16).
	AccessToken string    `json:"access_token,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Role        string    `json:"role,omitempty"`
	AuthMethod  string    `json:"auth_method,omitempty"`
	// MFA: parola doğru, kod bekleniyor (token yok; /auth/mfa ile tamamlanır).
	MFARequired bool   `json:"mfa_required,omitempty"`
	MFATicket   string `json:"mfa_ticket,omitempty"`
	// MFASetupRequired: admin için MFA zorunlu; token yalnızca kurulum uçlarını açar.
	MFASetupRequired bool `json:"mfa_setup_required,omitempty"`
	// RecoveryCodes yalnızca MFA etkinleştirme yanıtında, bir kez gösterilir.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

// refreshCookieName/Path: refresh token yalnızca auth uçlarına gönderilir (HttpOnly: JS okuyamaz).
const (
	refreshCookieName = "dlp_refresh"
	refreshCookiePath = "/api/v1/auth"
)

// refreshCookie maxAge<=0 ise çerezi siler. Strict+Path kısıtı ve Origin kontrolü (auth.RequireSameOrigin) CSRF'e karşıdır.
func refreshCookie(token string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{Name: refreshCookieName, Value: token, Path: refreshCookiePath,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(maxAge.Seconds())}
	if maxAge <= 0 {
		c.Value, c.MaxAge = "", -1
	}
	return c
}

// refreshTokenFrom cookie'den okur; geçiş için (bir sürüm, 1.3'te kaldırılacak) gövdedeki
// refresh_token da kabul edilir — eski web istemcisi açık oturumları kopmasın.
func refreshTokenFrom(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(refreshCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req)
	return req.RefreshToken
}

// auditLoginFailure başarısız girişi yazar (parola ASLA yazılmaz); reason: parola|kilit|mfa.
func (h *AuthHandler) auditLoginFailure(username, userID, ip, reason string) {
	if userID == "" {
		userID = "-"
	}
	writeAudit(h.db, "anonymous", userID, "auth.login_failed", "session", "", ip,
		fmt.Sprintf("başarısız giriş: kullanıcı=%q neden=%s", username, reason))
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	ip := auth.RealIP(r, nil)

	if auth.IsLockedOut(r.Context(), h.redis, ip) {
		writeError(w, http.StatusTooManyRequests, "çok fazla başarısız giriş, 15 dakika bekleyin")
		return
	}

	var req loginRequest
	if !decodeJSON(w, r, &req) {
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

	// Kilitli hesap: doğru parola da reddedilir, yanıt hatalı parolayla aynıdır
	// (numaralandırma yok). bcrypt'i yine çalıştırıp zamanlama farkını azaltır.
	if h.limiter.Locked(r.Context(), req.Username) {
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$dummydummydummydummydummyd"), []byte(req.Password))
		h.auditLoginFailure(req.Username, "", ip, "kilit")
		writeError(w, http.StatusUnauthorized, "hatalı kullanıcı adı veya şifre")
		return
	}

	var user models.AdminUser
	var local *models.AdminUser
	switch err := h.db.Where("username = ?", req.Username).First(&user).Error; {
	case err == nil:
		local = &user
	case err != gorm.ErrRecordNotFound:
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	var ldapUser *dlpldap.LDAPUser
	ok := checkLogin(local, req.Password, func() bool {
		ldapUser = h.ldapAuth(req.Username, req.Password)
		return ldapUser != nil
	})
	if ok && (local == nil || local.AuthSource == models.AuthSourceLDAP) {
		// LDAP doğrulandı: hesabı LDAP'ın döndürdüğü adla çöz/oluştur (yerel hesaba dokunmaz).
		local = h.ldapAccount(ldapUser)
		ok = local != nil
	}
	if !ok {
		auth.RecordLoginFailure(r.Context(), h.redis, ip)
		h.limiter.Fail(r.Context(), req.Username)
		id := ""
		if local != nil {
			id = local.ID
		}
		h.auditLoginFailure(req.Username, id, ip, "parola")
		log.Warn().Str("username", req.Username).Str("ip", ip).Msg("başarısız giriş denemesi")
		writeError(w, http.StatusUnauthorized, "hatalı kullanıcı adı veya şifre")
		return
	}
	method := "local"
	if local.AuthSource == models.AuthSourceLDAP {
		method = "ldap"
	}
	if h.primaryDone(w, r, local, method) {
		h.limiter.Clear(r.Context(), req.Username)
		auth.ClearLoginFailures(r.Context(), h.redis, ip)
	}
}

// primaryDone parola/SSO adımı geçildikten sonra çağrılır: MFA etkinse token yerine
// 5 dk'lık bilet döner (true dönmez: sayaçlar MFA tamamlanınca sıfırlanır), değilse
// token verir ve true döner.
func (h *AuthHandler) primaryDone(w http.ResponseWriter, r *http.Request, u *models.AdminUser, method string) bool {
	if !u.MFAEnabled {
		h.issueToken(w, r, u, method, time.Now().UTC(), nil)
		return true
	}
	t, err := h.jwtMgr.GenerateMFATicket(u.ID, method)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token üretilemedi")
		return false
	}
	writeJSON(w, http.StatusOK, loginResponse{MFARequired: true, MFATicket: t})
	return false
}

// checkLogin parola/LDAP kararını verir. Yerel hesapta yanlış parola ASLA LDAP'a
// düşmez; pasif hesap (yerel ya da LDAP) giriş yapamaz; LDAP yalnızca LDAP kaynaklı
// hesap ya da hiç olmayan kullanıcı (otomatik oluşturma) için denenir.
func checkLogin(user *models.AdminUser, password string, ldapOK func() bool) bool {
	if user == nil {
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$dummydummydummydummydummyd"), []byte(password))
		return ldapOK()
	}
	if user.AuthSource == models.AuthSourceLDAP {
		return user.Active && ldapOK()
	}
	return bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) == nil && user.Active
}

// unusableHash LDAP/Kerberos hesapları için kimsenin bilmediği rastgele parolanın
// bcrypt özeti (eskiden sabit "ldap-auth-only" parolasıyla yerel giriş mümkündü).
func unusableHash() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	h, _ := bcrypt.GenerateFromPassword([]byte(hex.EncodeToString(b)), bcrypt.MinCost)
	return string(h)
}

func (h *AuthHandler) ldapAuth(username, password string) *dlpldap.LDAPUser {
	ldapCfg, err := loadLDAPConfig(h.db)
	if err != nil {
		return nil
	}
	ldapUser, err := dlpldap.New(*ldapCfg).AuthenticateUser(username, password)
	if err != nil {
		log.Debug().Err(err).Str("username", username).Msg("LDAP kimlik doğrulama başarısız")
		return nil
	}
	return ldapUser
}

// ldapAccount LDAP kullanıcısının yönetici hesabını döndürür; yoksa viewer olarak
// oluşturur. Aynı adlı yerel/pasif hesap varsa nil (giriş reddedilir; rol/aktiflik değişmez).
func (h *AuthHandler) ldapAccount(lu *dlpldap.LDAPUser) *models.AdminUser {
	var user models.AdminUser
	err := h.db.Where("username = ?", lu.Username).First(&user).Error
	if err == gorm.ErrRecordNotFound {
		user = models.AdminUser{
			Username:     lu.Username,
			Email:        lu.Email,
			PasswordHash: unusableHash(),
			Role:         "viewer",
			Active:       true,
			AuthSource:   models.AuthSourceLDAP,
		}
		if h.db.Create(&user).Error != nil {
			return nil
		}
		log.Info().Str("username", user.Username).Msg("LDAP kullanıcısı otomatik oluşturuldu")
		return &user
	}
	if err != nil || user.AuthSource != models.AuthSourceLDAP || !user.Active {
		log.Warn().Str("username", lu.Username).Msg("LDAP girişi reddedildi: yerel/pasif hesapla çakışma")
		return nil
	}
	h.db.Model(&user).Update("email", lu.Email)
	return &user
}

// sessionIdle session_timeout_min ayarı (dk) hareketsizlik süresidir = refresh token ömrü.
func (h *AuthHandler) sessionIdle() time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(appSetting(h.db, "session_timeout_min")))
	if err != nil {
		n = 60
	}
	return time.Duration(min(max(n, 5), 1440)) * time.Minute
}

// issueToken oturum açar. authTime ilk giriş anıdır (refresh'te korunur, mutlak ömür buradan sayılır).
func (h *AuthHandler) issueToken(w http.ResponseWriter, r *http.Request, user *models.AdminUser, method string, authTime time.Time, recovery []string) {
	now := time.Now().UTC()
	setup := h.mfaSetupNeeded(user)
	accessToken, refreshToken, exp, err := h.jwtMgr.IssueSession(user.ID, user.Role, authTime, h.sessionIdle(), setup)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "geçersiz oturum")
		return
	}
	if method != "refresh" {
		h.db.Model(user).Update("last_login", now)
		log.Info().Str("username", user.Username).Str("method", method).Str("ip", extractIP(r)).Msg("başarılı giriş")
		writeAudit(h.db, "admin", user.ID, "auth.login", "session", "",
			extractIP(r), "giriş başarılı: method="+method)
	}

	maxAge := min(h.sessionIdle(), time.Until(authTime.Add(auth.MaxSessionLifetime)))
	http.SetCookie(w, refreshCookie(refreshToken, maxAge))
	writeJSON(w, http.StatusOK, loginResponse{
		AccessToken:      accessToken,
		ExpiresAt:        exp,
		Role:             user.Role,
		AuthMethod:       method,
		MFASetupRequired: setup,
		RecoveryCodes:    recovery,
	})
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	claims, err := h.jwtMgr.VerifyRefresh(r.Context(), refreshTokenFrom(w, r))
	if err != nil {
		http.SetCookie(w, refreshCookie("", 0)) // bayat çerezi temizle
		writeError(w, http.StatusUnauthorized, "geçersiz oturum")
		return
	}
	var user models.AdminUser
	if err := h.db.First(&user, "id = ?", claims.ActorID).Error; err != nil || !user.Active {
		writeError(w, http.StatusUnauthorized, "geçersiz oturum")
		return
	}
	// Rotasyon: eski refresh tek kullanımlık; ikinci kullanım reddedilir.
	if !h.jwtMgr.Guard().Revoke(r.Context(), claims.ID, claims.ExpiresAt.Time) {
		writeError(w, http.StatusUnauthorized, "geçersiz oturum")
		return
	}
	at := claims.IssuedAt.Time
	if claims.AuthTime != nil {
		at = claims.AuthTime.Time
	}
	h.issueToken(w, r, &user, "refresh", at, nil)
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	refresh := refreshTokenFrom(w, r)
	http.SetCookie(w, refreshCookie("", 0))
	g := h.jwtMgr.Guard()
	if c := auth.GetClaims(r.Context()); c != nil && c.ExpiresAt != nil {
		g.Revoke(r.Context(), c.ID, c.ExpiresAt.Time)
		if refresh != "" {
			if rc, err := h.jwtMgr.Verify(refresh); err == nil && rc.Typ == auth.TypRefresh && rc.ActorID == c.ActorID {
				g.Revoke(r.Context(), rc.ID, rc.ExpiresAt.Time)
			}
		}
		SharedEventBroker().CloseUser(c.ActorID) // açık SSE akışlarını kapat
		writeAudit(h.db, "admin", c.ActorID, "auth.logout", "session", "", extractIP(r), "çıkış")
	}
	w.WriteHeader(http.StatusNoContent)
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
			user = models.AdminUser{
				Username:     username,
				PasswordHash: unusableHash(),
				Role:         "viewer",
				Active:       true,
				AuthSource:   models.AuthSourceKerberos,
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
		// Dizin kimliği yerel (parolalı) hesabı devralamaz (K1'in Kerberos karşılığı).
		if user.AuthSource != models.AuthSourceKerberos && user.AuthSource != models.AuthSourceLDAP {
			log.Warn().Str("username", username).Msg("Kerberos girişi reddedildi: aynı adlı yerel hesap")
			writeError(w, http.StatusForbidden, "bu hesap Kerberos ile giriş yapamaz")
			return
		}
		// SSO MFA'yı atlayamaz: MFA etkinse token yerine bilet döner (kod /auth/mfa ile
		// verilir); zorunlu ama kurulu değilse token yalnızca kurulum uçlarını açar.
		h.primaryDone(w, r, &user, "kerberos")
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
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.KeytabB64 == "" {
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

// ChangePassword kişinin kendi parolasını değiştirir (yalnızca yerel hesap): eski parola
// zorunlu, politika uygulanır, mevcut tüm token'lar geçersiz olur ve taze oturum döner.
func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	u, c, ok := h.currentUser(w, r)
	if !ok {
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if u.AuthSource != "" && u.AuthSource != "local" {
		writeError(w, http.StatusBadRequest, "bu hesabın parolası dizin sunucusunda yönetilir")
		return
	}
	if h.limiter.Locked(r.Context(), u.Username) || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)) != nil {
		h.limiter.Fail(r.Context(), u.Username)
		writeError(w, http.StatusBadRequest, "mevcut parola hatalı")
		return
	}
	if msg := checkPasswordPolicy(req.NewPassword, u.Username, minPasswordLen(h.db)); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "şifre işlenemiyor")
		return
	}
	if err := h.db.Model(u).Updates(map[string]any{"password_hash": string(hash), "tokens_valid_after": time.Now().UTC()}).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	h.jwtMgr.Guard().Invalidate(u.ID)
	writeAudit(h.db, "admin", u.ID, "auth.password_change", "user", u.ID, extractIP(r), "parola değiştirildi")
	h.reissue(w, r, u.ID, c, nil)
}
