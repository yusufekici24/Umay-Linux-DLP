package api

import (
	"net/http"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type UserHandler struct {
	db    *gorm.DB
	guard *auth.Guard
}

// WithGuard rol/aktiflik değişiminde kullanıcı önbelleğini temizlemek için bağlar.
func (h *UserHandler) WithGuard(g *auth.Guard) *UserHandler {
	h.guard = g
	return h
}

func NewUserHandler(db *gorm.DB) *UserHandler {
	return &UserHandler{db: db}
}

type createUserRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type updateUserRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Active   *bool  `json:"active"`
}

type userResponse struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	Role      string `json:"role"`
	Active    bool   `json:"active"`
	CreatedAt string `json:"created_at"`
}

func (h *UserHandler) List(w http.ResponseWriter, r *http.Request) {
	var users []models.AdminUser
	if err := h.db.Order("username").Find(&users).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	out := make([]userResponse, 0, len(users))
	for _, u := range users {
		out = append(out, toUserResponse(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *UserHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "kullanıcı adı ve şifre gerekli")
		return
	}
	if !isValidUsername(req.Username) {
		writeError(w, http.StatusBadRequest, "geçersiz kullanıcı adı (yalnızca harf, rakam, . _ - @)")
		return
	}
	if len(req.Password) < 8 || len(req.Password) > 72 {
		writeError(w, http.StatusBadRequest, "şifre 8-72 karakter olmalı")
		return
	}
	if req.Email != "" && !isValidEmail(req.Email) {
		writeError(w, http.StatusBadRequest, "geçersiz e-posta adresi")
		return
	}
	if !h.isValidRole(req.Role) {
		req.Role = "viewer"
	}

	if overResourceCap(h.db, &models.AdminUser{}, maxUsers) {
		writeError(w, http.StatusConflict, "kullanıcı sayısı üst sınıra ulaştı")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "şifre işlenemiyor")
		return
	}

	user := models.AdminUser{
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: string(hash),
		Role:         req.Role,
		Active:       true,
	}
	if err := h.db.Create(&user).Error; err != nil {
		writeError(w, http.StatusConflict, "kullanıcı adı zaten mevcut")
		return
	}

	caller := auth.GetClaims(r.Context())
	writeAudit(h.db, "admin", caller.ActorID, "user.create", "user", user.ID,
		extractIP(r), "kullanıcı oluşturuldu: "+user.Username+" rol="+user.Role)

	writeJSON(w, http.StatusCreated, toUserResponse(user))
}

func (h *UserHandler) Update(w http.ResponseWriter, r *http.Request) {
	callerClaims := auth.GetClaims(r.Context())
	userID := r.PathValue("id")
	if !isValidUUID(userID) {
		writeError(w, http.StatusBadRequest, "geçersiz kullanıcı id")
		return
	}

	var user models.AdminUser
	if err := h.db.First(&user, "id = ?", userID).Error; err != nil {
		writeError(w, http.StatusNotFound, "kullanıcı bulunamadı")
		return
	}

	if user.Username == "admin" && callerClaims.ActorID != user.ID {
		writeError(w, http.StatusForbidden, "admin hesabı yalnızca kendisi tarafından güncellenebilir")
		return
	}

	var req updateUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Email != "" && !isValidEmail(req.Email) {
		writeError(w, http.StatusBadRequest, "geçersiz e-posta adresi")
		return
	}
	if req.Password != "" && (len(req.Password) < 8 || len(req.Password) > 72) {
		writeError(w, http.StatusBadRequest, "şifre 8-72 karakter olmalı")
		return
	}

	updates := map[string]any{}
	if req.Email != "" {
		updates["email"] = req.Email
	}
	if req.Password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "şifre işlenemiyor")
			return
		}
		updates["password_hash"] = string(hash)
	}
	if h.isValidRole(req.Role) {

		if user.Username == "admin" && req.Role != "admin" {
			writeError(w, http.StatusForbidden, "admin kullanıcısının rolü değiştirilemez")
			return
		}
		updates["role"] = req.Role
	}
	if req.Active != nil {

		if user.Username == "admin" && !*req.Active {
			writeError(w, http.StatusForbidden, "admin kullanıcısı devre dışı bırakılamaz")
			return
		}
		updates["active"] = *req.Active
	}

	h.db.Model(&user).Updates(updates)
	h.guard.Invalidate(user.ID)

	writeAudit(h.db, "admin", callerClaims.ActorID, "user.update", "user", user.ID,
		extractIP(r), "kullanıcı güncellendi: "+user.Username)

	writeJSON(w, http.StatusOK, toUserResponse(user))
}

func (h *UserHandler) Delete(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())
	userID := r.PathValue("id")
	if !isValidUUID(userID) {
		writeError(w, http.StatusBadRequest, "geçersiz kullanıcı id")
		return
	}

	if caller != nil && caller.ActorID == userID {
		writeError(w, http.StatusForbidden, "kendi hesabınızı silemezsiniz")
		return
	}

	var user models.AdminUser
	if err := h.db.First(&user, "id = ?", userID).Error; err != nil {
		writeError(w, http.StatusNotFound, "kullanıcı bulunamadı")
		return
	}

	if user.Username == "admin" {
		writeError(w, http.StatusForbidden, "admin kullanıcısı silinemez")
		return
	}

	h.db.Delete(&user)
	h.guard.Invalidate(user.ID)

	writeAudit(h.db, "admin", caller.ActorID, "user.delete", "user", userID,
		extractIP(r), "kullanıcı silindi: "+user.Username)

	w.WriteHeader(http.StatusNoContent)
}

func (h *UserHandler) isValidRole(role string) bool {
	if role == "" {
		return false
	}
	var count int64
	h.db.Model(&models.AdminRole{}).Where("name = ?", role).Count(&count)
	return count > 0
}

func toUserResponse(u models.AdminUser) userResponse {
	return userResponse{
		ID:        u.ID,
		Username:  u.Username,
		Email:     u.Email,
		Role:      u.Role,
		Active:    u.Active,
		CreatedAt: u.CreatedAt.Format("2006-01-02T15:04:05Z"),
	}
}
