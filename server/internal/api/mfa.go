package api

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/secret"
	"golang.org/x/crypto/bcrypt"
)

const (
	recoveryCodeCount = 10
	recoveryAlphabet  = "abcdefghijkmnpqrstuvwxyz23456789"
	mfaIssuer         = "LinuxDLP"
)

// newRecoveryCodes düz kodları ("xxxxx-xxxxx") ve bcrypt özetlerini üretir.
func newRecoveryCodes() (plain, hashes []string) {
	for i := 0; i < recoveryCodeCount; i++ {
		b := make([]byte, 10)
		_, _ = rand.Read(b)
		for j := range b {
			b[j] = recoveryAlphabet[int(b[j])%len(recoveryAlphabet)]
		}
		code := string(b[:5]) + "-" + string(b[5:])
		h, _ := bcrypt.GenerateFromPassword([]byte(normRecovery(code)), bcrypt.DefaultCost)
		plain, hashes = append(plain, code), append(hashes, string(h))
	}
	return
}

func normRecovery(c string) string {
	return strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(c))
}

// consumeRecovery eşleşen kurtarma kodunu listeden düşürür (tek kullanımlık).
func consumeRecovery(hashes []string, code string) ([]string, bool) {
	n := normRecovery(code)
	for i, h := range hashes {
		if bcrypt.CompareHashAndPassword([]byte(h), []byte(n)) == nil {
			return append(append([]string{}, hashes[:i]...), hashes[i+1:]...), true
		}
	}
	return hashes, false
}

func isTOTPCode(c string) bool {
	if len(c) != 6 {
		return false
	}
	for _, r := range c {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// checkSecondFactor TOTP ya da kurtarma kodunu doğrular ve tüketir. Tekrar kullanım
// (aynı zaman adımı / kullanılmış kurtarma kodu) koşullu UPDATE ile atomik reddedilir.
func (h *AuthHandler) checkSecondFactor(user *models.AdminUser, code string) bool {
	code = strings.TrimSpace(code)
	if user.MFASecret == "" || code == "" {
		return false
	}
	if isTOTPCode(code) {
		step, ok := auth.VerifyTOTP(secret.DecryptSecret(user.MFASecret), code, time.Now(), user.MFALastStep)
		if !ok {
			return false
		}
		res := h.db.Model(&models.AdminUser{}).Where("id = ? AND mfa_last_step < ?", user.ID, step).Update("mfa_last_step", step)
		return res.Error == nil && res.RowsAffected == 1
	}
	var hashes []string
	if json.Unmarshal([]byte(user.MFARecoveryCodes), &hashes) != nil {
		return false
	}
	rest, ok := consumeRecovery(hashes, code)
	if !ok {
		return false
	}
	b, _ := json.Marshal(rest)
	res := h.db.Model(&models.AdminUser{}).Where("id = ? AND mfa_recovery_codes = ?", user.ID, user.MFARecoveryCodes).
		Update("mfa_recovery_codes", string(b))
	return res.Error == nil && res.RowsAffected == 1
}

// mfaSetupNeeded: mfa_required_for_admin açık, hesap admin ve MFA kurulu değil.
func (h *AuthHandler) mfaSetupNeeded(u *models.AdminUser) bool {
	return u.Role == "admin" && !u.MFAEnabled && appSetting(h.db, "mfa_required_for_admin") == "true"
}

func (h *AuthHandler) currentUser(w http.ResponseWriter, r *http.Request) (*models.AdminUser, *auth.Claims, bool) {
	c := auth.GetClaims(r.Context())
	var u models.AdminUser
	if c == nil || h.db.First(&u, "id = ?", c.ActorID).Error != nil {
		writeError(w, http.StatusUnauthorized, "geçersiz oturum")
		return nil, nil, false
	}
	return &u, c, true
}

// MFASetup yeni TOTP sırrı üretir (henüz etkin değil); secret + otpauth URI döner.
func (h *AuthHandler) MFASetup(w http.ResponseWriter, r *http.Request) {
	u, _, ok := h.currentUser(w, r)
	if !ok {
		return
	}
	if u.MFAEnabled {
		writeError(w, http.StatusConflict, "MFA zaten etkin; önce kapatın")
		return
	}
	sec := auth.NewTOTPSecret()
	if err := h.db.Model(u).Updates(map[string]any{"mfa_secret": secret.EncryptSecret(sec), "mfa_last_step": 0}).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": sec, "uri": auth.TOTPURI(mfaIssuer, u.Username, sec)})
}

// MFAEnable kurulumu kodla doğrular, kurtarma kodlarını üretir ve taze oturum döner.
func (h *AuthHandler) MFAEnable(w http.ResponseWriter, r *http.Request) {
	u, c, ok := h.currentUser(w, r)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if u.MFAEnabled || u.MFASecret == "" {
		writeError(w, http.StatusConflict, "önce MFA kurulumunu başlatın")
		return
	}
	if h.limiter.Locked(r.Context(), u.Username) || !h.checkSecondFactor(u, req.Code) {
		h.limiter.Fail(r.Context(), u.Username)
		writeError(w, http.StatusBadRequest, "geçersiz doğrulama kodu")
		return
	}
	plain, hashes := newRecoveryCodes()
	hb, _ := json.Marshal(hashes)
	if err := h.db.Model(u).Updates(map[string]any{"mfa_enabled": true, "mfa_recovery_codes": string(hb)}).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeAudit(h.db, "admin", u.ID, "auth.mfa_enable", "user", u.ID, extractIP(r), "MFA etkinleştirildi")
	h.jwtMgr.Guard().Revoke(r.Context(), c.ID, c.ExpiresAt.Time) // MFASetup kısıtlı eski token yerine yenisi
	h.reissue(w, r, u.ID, c, plain)
}

// Not: me/* uçlarında yanlış kod/parola 400 döner; 401 web istemcisinde oturumu sonlandırır.
// MFADisable parola + güncel kod ister (kod kurtarma kodu da olabilir).
func (h *AuthHandler) MFADisable(w http.ResponseWriter, r *http.Request) {
	u, c, ok := h.currentUser(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !u.MFAEnabled {
		writeError(w, http.StatusConflict, "MFA etkin değil")
		return
	}
	if h.mfaRequiredFor(u) {
		writeError(w, http.StatusForbidden, "admin hesapları için MFA zorunlu, kapatılamaz")
		return
	}
	if h.limiter.Locked(r.Context(), u.Username) || !h.checkPassword(u, req.Password) || !h.checkSecondFactor(u, req.Code) {
		h.limiter.Fail(r.Context(), u.Username)
		writeError(w, http.StatusBadRequest, "parola veya doğrulama kodu hatalı")
		return
	}
	if err := h.db.Model(u).Updates(map[string]any{
		"mfa_enabled": false, "mfa_secret": "", "mfa_last_step": 0, "mfa_recovery_codes": "",
		"tokens_valid_after": time.Now().UTC(),
	}).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	h.jwtMgr.Guard().Invalidate(u.ID)
	writeAudit(h.db, "admin", u.ID, "auth.mfa_disable", "user", u.ID, extractIP(r), "MFA kapatıldı")
	h.reissue(w, r, u.ID, c, nil)
}

func (h *AuthHandler) mfaRequiredFor(u *models.AdminUser) bool {
	return u.Role == "admin" && appSetting(h.db, "mfa_required_for_admin") == "true"
}

// checkPassword kimlik kaynağına göre mevcut parolayı doğrular (Kerberos hesabında parola yoktur).
func (h *AuthHandler) checkPassword(u *models.AdminUser, pw string) bool {
	switch u.AuthSource {
	case models.AuthSourceKerberos:
		return true
	case models.AuthSourceLDAP:
		return h.ldapAuth(u.Username, pw) != nil
	}
	return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(pw)) == nil
}

// MFALogin parola adımından alınan bilet + TOTP/kurtarma kodu ile asıl token çiftini verir.
func (h *AuthHandler) MFALogin(w http.ResponseWriter, r *http.Request) {
	ip := auth.RealIP(r, nil)
	if auth.IsLockedOut(r.Context(), h.redis, ip) {
		writeError(w, http.StatusTooManyRequests, "çok fazla başarısız giriş, 15 dakika bekleyin")
		return
	}
	var req struct {
		Ticket string `json:"ticket"`
		Code   string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	tc, err := h.jwtMgr.VerifyMFATicket(r.Context(), req.Ticket)
	var u models.AdminUser
	if err != nil || h.db.First(&u, "id = ?", tc.ActorID).Error != nil || !u.Active || !u.MFAEnabled {
		writeError(w, http.StatusUnauthorized, "oturum süresi doldu, yeniden giriş yapın")
		return
	}
	reason := ""
	switch {
	case h.limiter.Locked(r.Context(), u.Username):
		reason = "kilit"
	case !h.checkSecondFactor(&u, req.Code):
		reason = "mfa"
		h.limiter.Fail(r.Context(), u.Username)
	}
	if reason != "" {
		auth.RecordLoginFailure(r.Context(), h.redis, ip)
		h.auditLoginFailure(u.Username, u.ID, ip, reason)
		writeError(w, http.StatusUnauthorized, "geçersiz doğrulama kodu")
		return
	}
	if !h.jwtMgr.Guard().Revoke(r.Context(), tc.ID, tc.ExpiresAt.Time) { // bilet tek kullanımlık
		writeError(w, http.StatusUnauthorized, "oturum süresi doldu, yeniden giriş yapın")
		return
	}
	h.limiter.Clear(r.Context(), u.Username)
	auth.ClearLoginFailures(r.Context(), h.redis, ip)
	h.issueToken(w, r, &u, tc.Role, time.Now().UTC(), nil)
}

// reissue kullanıcıyı DB'den yeniden okuyup (güncel MFA/rol durumu) mevcut oturumun
// auth_time'ını koruyarak taze token çifti döner.
func (h *AuthHandler) reissue(w http.ResponseWriter, r *http.Request, id string, c *auth.Claims, recovery []string) {
	var u models.AdminUser
	if err := h.db.First(&u, "id = ?", id).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	h.issueToken(w, r, &u, "refresh", authTimeOf(c), recovery)
}

func authTimeOf(c *auth.Claims) time.Time {
	if c.AuthTime != nil {
		return c.AuthTime.Time
	}
	return c.IssuedAt.Time
}
