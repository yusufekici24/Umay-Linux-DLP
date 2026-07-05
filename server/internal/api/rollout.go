package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/ws"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// RolloutHandler aşamalı (canary) ajan güncellemesini yönetir. Güncelleme
// komutunu doğrudan agent_remote'daki buildCommandPayload ile üretir; böylece
// imza/replay koruması aynı yoldan geçer.
type RolloutHandler struct {
	db  *gorm.DB
	hub *ws.Hub
}

func NewRolloutHandler(db *gorm.DB, hub *ws.Hub) *RolloutHandler {
	return &RolloutHandler{db: db, hub: hub}
}

type rolloutRequest struct {
	commandRequest
	GroupID       *uint `json:"group_id"`
	CanaryPercent int   `json:"canary_percent"`
	SoakMinutes   int   `json:"soak_minutes"`
}

func (h *RolloutHandler) List(w http.ResponseWriter, r *http.Request) {
	var rollouts []models.Rollout
	if err := h.db.Order("created_at DESC").Limit(50).Find(&rollouts).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	// Signature panelde gereksiz + hassas; gizle.
	for i := range rollouts {
		rollouts[i].Signature = ""
	}
	writeJSON(w, http.StatusOK, rollouts)
}

// Create yeni aşamalı güncelleme başlatır: canary alt kümesine hemen komut gönderir.
func (h *RolloutHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req rolloutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek gövdesi")
		return
	}
	if msg := validateUpdateRequest(&req.commandRequest); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if req.CanaryPercent <= 0 || req.CanaryPercent >= 100 {
		req.CanaryPercent = 10
	}
	if req.SoakMinutes <= 0 {
		req.SoakMinutes = 30
	}

	// Hedef ajanlar: grup verildiyse grup, yoksa tüm ajanlar.
	var agentIDs []string
	q := h.db.Model(&models.Agent{})
	if req.GroupID != nil {
		q = q.Where("group_id = ?", *req.GroupID)
	}
	q.Pluck("id", &agentIDs)
	if len(agentIDs) == 0 {
		writeError(w, http.StatusBadRequest, "hedef ajan yok")
		return
	}

	// Canary alt kümesi: en az 1 ajan.
	canaryCount := len(agentIDs) * req.CanaryPercent / 100
	if canaryCount < 1 {
		canaryCount = 1
	}
	canaryIDs := agentIDs[:canaryCount]

	canaryJSON, _ := json.Marshal(canaryIDs)
	now := time.Now().UTC()
	rollout := models.Rollout{
		TargetVer:     req.TargetVer,
		DownloadURL:   req.DownloadURL,
		ExpectedSHA:   req.ExpectedSHA,
		Signature:     req.Signature,
		GroupID:       req.GroupID,
		Status:        "soaking",
		CanaryPercent: req.CanaryPercent,
		SoakMinutes:   req.SoakMinutes,
		CanaryAgents:  canaryJSON,
		TotalAgents:   len(agentIDs),
		CanaryCount:   canaryCount,
		CanaryAt:      &now,
	}
	if claims := auth.GetClaims(r.Context()); claims != nil {
		rollout.CreatedBy = claims.ActorID
	}
	if err := h.db.Create(&rollout).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "rollout oluşturulamadı")
		return
	}

	delivered := h.pushUpdate(canaryIDs, &req.commandRequest)
	if claims := auth.GetClaims(r.Context()); claims != nil {
		writeAudit(h.db, "admin", claims.ActorID, "rollout_canary", "rollout",
			strconv.FormatUint(uint64(rollout.ID), 10), r.RemoteAddr,
			"v"+req.TargetVer+" canary="+strconv.Itoa(canaryCount)+"/"+strconv.Itoa(len(agentIDs)))
	}
	log.Info().Uint("rollout", rollout.ID).Str("version", req.TargetVer).
		Int("canary", canaryCount).Int("delivered", delivered).Msg("canary güncelleme başlatıldı")

	writeJSON(w, http.StatusCreated, map[string]any{
		"rollout":         rollout,
		"canary_count":    canaryCount,
		"delivered_count": delivered,
		"soak_minutes":    req.SoakMinutes,
	})
}

// Promote canary sonrası kalan ajanlara güncellemeyi terfi eder (manuel).
func (h *RolloutHandler) Promote(w http.ResponseWriter, r *http.Request) {
	rollout, ok := h.load(w, r)
	if !ok {
		return
	}
	if rollout.Status == "completed" || rollout.Status == "aborted" {
		writeError(w, http.StatusConflict, "rollout zaten sonuçlanmış")
		return
	}
	delivered := h.promoteRollout(rollout)
	if claims := auth.GetClaims(r.Context()); claims != nil {
		writeAudit(h.db, "admin", claims.ActorID, "rollout_promote", "rollout",
			strconv.FormatUint(uint64(rollout.ID), 10), r.RemoteAddr, "manuel terfi")
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "promoting", "delivered_count": delivered})
}

// Abort rollout'u iptal eder (kalan ajanlara komut gönderilmez).
func (h *RolloutHandler) Abort(w http.ResponseWriter, r *http.Request) {
	rollout, ok := h.load(w, r)
	if !ok {
		return
	}
	h.db.Model(rollout).Updates(map[string]any{"status": "aborted", "status_reason": "operatör tarafından iptal edildi"})
	if claims := auth.GetClaims(r.Context()); claims != nil {
		writeAudit(h.db, "admin", claims.ActorID, "rollout_abort", "rollout",
			strconv.FormatUint(uint64(rollout.ID), 10), r.RemoteAddr, "")
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "aborted"})
}

func (h *RolloutHandler) load(w http.ResponseWriter, r *http.Request) (*models.Rollout, bool) {
	var rollout models.Rollout
	if err := h.db.First(&rollout, "id = ?", r.PathValue("id")).Error; err != nil {
		writeError(w, http.StatusNotFound, "rollout bulunamadı")
		return nil, false
	}
	return &rollout, true
}

// promoteRollout kalan (canary olmayan) ajanlara güncelleme komutu gönderir.
func (h *RolloutHandler) promoteRollout(rollout *models.Rollout) int {
	var allIDs []string
	q := h.db.Model(&models.Agent{})
	if rollout.GroupID != nil {
		q = q.Where("group_id = ?", *rollout.GroupID)
	}
	q.Pluck("id", &allIDs)

	var canary []string
	_ = json.Unmarshal(rollout.CanaryAgents, &canary)
	canarySet := make(map[string]bool, len(canary))
	for _, id := range canary {
		canarySet[id] = true
	}
	rest := make([]string, 0, len(allIDs))
	for _, id := range allIDs {
		if !canarySet[id] {
			rest = append(rest, id)
		}
	}

	req := &commandRequest{
		DownloadURL: rollout.DownloadURL,
		ExpectedSHA: rollout.ExpectedSHA,
		TargetVer:   rollout.TargetVer,
		Signature:   rollout.Signature,
	}
	delivered := h.pushUpdate(rest, req)

	now := time.Now().UTC()
	h.db.Model(rollout).Updates(map[string]any{
		"status":         "completed",
		"promoted_count": len(rest),
		"promoted_at":    now,
		"status_reason":  "kalan ajanlara terfi edildi",
	})
	log.Info().Uint("rollout", rollout.ID).Int("promoted", len(rest)).Msg("rollout terfi edildi")
	return delivered
}

// pushUpdate verilen ajanlara imzalı update komutu gönderir (bağlı olanlara).
func (h *RolloutHandler) pushUpdate(agentIDs []string, req *commandRequest) int {
	commandID := uuid.New().String()
	payload := buildCommandPayload("update", commandID, req)
	delivered := 0
	for _, id := range agentIDs {
		if h.hub.IsConnected(id) && h.hub.SendToAgent(id, payload) {
			delivered++
		}
	}
	return delivered
}
