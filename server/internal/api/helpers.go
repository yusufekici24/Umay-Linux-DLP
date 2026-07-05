package api

import (
	"encoding/json"
	"net/http"

	"github.com/linuxdlp/server/internal/db/models"
	"gorm.io/gorm"
)

func roleExists(db *gorm.DB, role string) bool {
	if role == "" {
		return false
	}
	var count int64
	db.Model(&models.AdminRole{}).Where("name = ?", role).Count(&count)
	return count > 0
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"code": status, "message": msg})
}
