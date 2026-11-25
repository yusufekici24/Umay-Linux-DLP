package api

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

func writeAudit(db *gorm.DB, actorType, actorID, action, resource, resourceID, ip, details string) {
	entry := models.AuditLog{
		ActorType:  actorType,
		ActorID:    actorID,
		Action:     action,
		Resource:   resource,
		ResourceID: resourceID,
		IPAddress:  ip,
		Details:    details,
		Timestamp:  time.Now().UTC(),
	}
	if err := db.Create(&entry).Error; err != nil {
		log.Error().Err(err).Str("action", action).Str("actor", actorID).Msg("denetim kaydı yazılamadı")
	}
}

type AuditHandler struct {
	db *gorm.DB
}

func NewAuditHandler(db *gorm.DB) *AuditHandler {
	return &AuditHandler{db: db}
}

func (h *AuditHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	limit := 50
	page := 0
	if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 && l <= 500 {
		limit = l
	}
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p >= 0 {
		page = p
	}

	query := h.db.Model(&models.AuditLog{}).Order("timestamp DESC")

	if v := q.Get("actor_id"); v != "" {
		query = query.Where("actor_id = ?", v)
	}
	if v := q.Get("actor_type"); v != "" {
		query = query.Where("actor_type = ?", v)
	}
	if v := q.Get("action"); v != "" {
		query = query.Where("action LIKE ?", fmt.Sprintf("%%%s%%", v))
	}
	if v := q.Get("resource"); v != "" {
		query = query.Where("resource = ?", v)
	}
	if v := q.Get("from"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			query = query.Where("timestamp >= ?", t)
		}
	}
	if v := q.Get("to"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			query = query.Where("timestamp <= ?", t)
		}
	}

	var total int64
	query.Count(&total)

	var logs []models.AuditLog
	if err := query.Offset(page * limit).Limit(limit).Find(&logs).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total": total,
		"page":  page,
		"limit": limit,
		"items": logs,
	})
}
