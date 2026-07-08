package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"gorm.io/gorm"
)

type GroupHandler struct {
	db *gorm.DB
}

func NewGroupHandler(db *gorm.DB) *GroupHandler {
	return &GroupHandler{db: db}
}

type groupRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (h *GroupHandler) List(w http.ResponseWriter, r *http.Request) {
	var groups []models.AgentGroup
	if err := h.db.Order("name").Find(&groups).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	type groupWithCount struct {
		models.AgentGroup
		AgentCount int64 `json:"agent_count"`
	}
	out := make([]groupWithCount, 0, len(groups))
	for _, g := range groups {
		var count int64
		h.db.Model(&models.Agent{}).Where("group_id = ?", g.ID).Count(&count)
		out = append(out, groupWithCount{AgentGroup: g, AgentCount: count})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *GroupHandler) Create(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	var req groupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek")
		return
	}
	name, ok := validName(req.Name, 128)
	if !ok {
		writeError(w, http.StatusBadRequest, "grup adı gerekli (en fazla 128 karakter)")
		return
	}
	desc, ok := validOptionalText(req.Description, 512)
	if !ok {
		writeError(w, http.StatusBadRequest, "açıklama çok uzun (en fazla 512 karakter)")
		return
	}
	group := models.AgentGroup{Name: name, Description: desc}
	if err := h.db.Create(&group).Error; err != nil {
		writeError(w, http.StatusConflict, "grup oluşturulamadı (ad benzersiz olmalı)")
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "group.create", "agent_group",
		strconv.Itoa(int(group.ID)), extractIP(r), "grup oluşturuldu: "+group.Name)
	writeJSON(w, http.StatusCreated, group)
}

func (h *GroupHandler) Update(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz id")
		return
	}
	var group models.AgentGroup
	if err := h.db.First(&group, id).Error; err != nil {
		writeError(w, http.StatusNotFound, "grup bulunamadı")
		return
	}
	var req groupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek")
		return
	}
	name, ok := validName(req.Name, 128)
	if !ok {
		writeError(w, http.StatusBadRequest, "grup adı gerekli (en fazla 128 karakter)")
		return
	}
	desc, ok := validOptionalText(req.Description, 512)
	if !ok {
		writeError(w, http.StatusBadRequest, "açıklama çok uzun (en fazla 512 karakter)")
		return
	}
	h.db.Model(&group).Updates(map[string]any{"name": name, "description": desc})
	writeAudit(h.db, "admin", claims.ActorID, "group.update", "agent_group",
		r.PathValue("id"), extractIP(r), "grup güncellendi: "+name)
	writeJSON(w, http.StatusOK, group)
}

func (h *GroupHandler) Delete(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz id")
		return
	}

	h.db.Model(&models.Agent{}).Where("group_id = ?", id).Update("group_id", nil)
	if err := h.db.Delete(&models.AgentGroup{}, id).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "grup silinemedi")
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "group.delete", "agent_group",
		r.PathValue("id"), extractIP(r), "grup silindi")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *GroupHandler) BulkAssign(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	groupIDStr := r.PathValue("id")

	var req struct {
		AgentIDs []string `json:"agent_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.AgentIDs) == 0 {
		writeError(w, http.StatusBadRequest, "en az bir ajan gerekli")
		return
	}

	var groupID *uint
	if groupIDStr != "0" {
		id, err := strconv.Atoi(groupIDStr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "geçersiz grup id")
			return
		}
		var g models.AgentGroup
		if err := h.db.First(&g, id).Error; err != nil {
			writeError(w, http.StatusNotFound, "grup bulunamadı")
			return
		}
		gid := uint(id)
		groupID = &gid
	}

	res := h.db.Model(&models.Agent{}).Where("id IN ?", req.AgentIDs).Update("group_id", groupID)
	if res.Error != nil {
		writeError(w, http.StatusInternalServerError, "toplu atama başarısız")
		return
	}

	action := "group.bulk_assign"
	detail := fmt.Sprintf("%d ajan gruba atandı (grup=%s)", res.RowsAffected, groupIDStr)
	if groupID == nil {
		action = "group.bulk_unassign"
		detail = fmt.Sprintf("%d ajan gruptan çıkarıldı", res.RowsAffected)
	}
	writeAudit(h.db, "admin", claims.ActorID, action, "agent_group", groupIDStr, extractIP(r), detail)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "affected": res.RowsAffected})
}

func (h *GroupHandler) AssignAgent(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	agentID := r.PathValue("id")

	var req struct {
		GroupID *uint `json:"group_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek")
		return
	}

	var agent models.Agent
	if err := h.db.First(&agent, "id = ?", agentID).Error; err != nil {
		writeError(w, http.StatusNotFound, "agent bulunamadı")
		return
	}

	if req.GroupID != nil {
		var g models.AgentGroup
		if err := h.db.First(&g, *req.GroupID).Error; err != nil {
			writeError(w, http.StatusBadRequest, "grup bulunamadı")
			return
		}
	}

	if err := h.db.Model(&agent).Update("group_id", req.GroupID).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "atama başarısız")
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "agent.assign_group", "agent",
		agentID, extractIP(r), "ajan grup ataması güncellendi")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
