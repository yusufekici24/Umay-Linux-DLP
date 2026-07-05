package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
)

// StartSoakWorker soaking durumundaki rollout'ları periyodik değerlendirir:
// canary bekleme süresi dolunca canary ajanların sağlığına bakar ve sağlıklıysa
// kalan ajanlara otomatik terfi eder, değilse başarısız işaretler (halt).
func (h *RolloutHandler) StartSoakWorker(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.evaluateSoaking()
			}
		}
	}()
	log.Info().Msg("rollout soak değerlendirici başlatıldı")
}

func (h *RolloutHandler) evaluateSoaking() {
	var rollouts []models.Rollout
	if err := h.db.Where("status = ?", "soaking").Find(&rollouts).Error; err != nil {
		return
	}
	for i := range rollouts {
		h.evaluateOne(&rollouts[i])
	}
}

func (h *RolloutHandler) evaluateOne(rollout *models.Rollout) {
	if rollout.CanaryAt == nil {
		return
	}
	// Bekleme süresi dolmadıysa bekle.
	if time.Since(*rollout.CanaryAt) < time.Duration(rollout.SoakMinutes)*time.Minute {
		return
	}

	var canary []string
	_ = json.Unmarshal(rollout.CanaryAgents, &canary)
	if len(canary) == 0 {
		h.markFailed(rollout, "canary ajan listesi boş")
		return
	}

	// Canary sağlık ölçümü: hedef sürüme ulaşan ve hâlâ çevrimiçi ajanlar.
	var updated, offline int64
	onlineCutoff := time.Now().Add(-10 * time.Minute)
	for _, id := range canary {
		var agent models.Agent
		if err := h.db.Select("agent_version", "last_seen", "status").
			First(&agent, "id = ?", id).Error; err != nil {
			offline++
			continue
		}
		if agent.LastSeen.Before(onlineCutoff) {
			// Güncelleme sonrası geri gelmeyen ajan = olası bozuk güncelleme.
			offline++
			continue
		}
		if agent.AgentVersion == rollout.TargetVer {
			updated++
		}
	}

	// Karar: hiç ajan düşmemişse ve çoğunluk güncellendiyse terfi et.
	// Aksi halde başarısız (operatör inceleyip manuel terfi/iptal edebilir).
	need := int64(len(canary))/2 + 1
	switch {
	case offline > 0:
		h.markFailed(rollout,
			"canary ajanlarından biri güncelleme sonrası çevrimdışı — otomatik terfi durduruldu")
	case updated >= need:
		log.Info().Uint("rollout", rollout.ID).
			Int64("updated", updated).Int("canary", len(canary)).
			Msg("canary sağlıklı, otomatik terfi ediliyor")
		h.promoteRollout(rollout)
	default:
		h.markFailed(rollout,
			"canary ajanların çoğu hedef sürüme ulaşmadı — otomatik terfi durduruldu")
	}
}

func (h *RolloutHandler) markFailed(rollout *models.Rollout, reason string) {
	h.db.Model(rollout).Updates(map[string]any{"status": "failed", "status_reason": reason})
	log.Warn().Uint("rollout", rollout.ID).Str("reason", reason).Msg("canary rollout durduruldu")
}
