package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/notify"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

type AgentHandler struct {
	db       *gorm.DB
	notifier *notify.Notifier
}

func NewAgentHandler(db *gorm.DB) *AgentHandler {
	return &AgentHandler{db: db}
}

// WithNotifier audit anchoring anomalilerinin alarm kanallarına (e-posta/webhook
// vb.) iletilmesini sağlar. Verilmezse anomali yalnızca Event+Alert olarak
// kaydedilir ve sunucu loguna yazılır.
func (h *AgentHandler) WithNotifier(n *notify.Notifier) *AgentHandler {
	h.notifier = n
	return h
}

type registerRequest struct {
	Hostname     string `json:"hostname"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
	HardwareID   string `json:"hardware_id"`
}

type registerResponse struct {
	AgentID string `json:"agent_id"`
}

// Ajan durumları (Register/Approve akışı). "enrolled": sertifika imzalandı ama
// ajan henüz kayıt olmadı; "pending_approval": aynı hardware_id başka bir
// sertifikayla geldi, admin onayı bekliyor. İkisi de mTLS ajan uçlarına
// (olay/politika/heartbeat) giremez.
const (
	AgentStatusEnrolled = "enrolled"
	AgentStatusPending  = "pending_approval"
)

type regDecision int

const (
	regAllow regDecision = iota
	regPending
	regReject
)

// decideRegistration kayıt isteğinin sonucunu saf olarak belirler.
// certAgent: istemci sertifikasının seri numarasıyla eşleşen satır (yoksa nil).
// others: aynı hardware_id'li, BAŞKA sertifikalı onaylanmış satırlar.
func decideRegistration(certAgent *models.Agent, others []models.Agent) regDecision {
	if certAgent != nil && certAgent.Status == "revoked" {
		return regReject
	}
	for _, o := range others {
		if o.Status == "revoked" {
			return regReject // iptal edilmiş makine yeniden kayıtla dirilemez
		}
	}
	if certAgent != nil && certAgent.Status == AgentStatusPending {
		return regPending // onay gelene kadar bekler
	}
	if len(others) > 0 {
		return regPending // mevcut ajanın hardware_id'si başka sertifikayla: devralma yok
	}
	return regAllow
}

func (h *AgentHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek gövdesi")
		return
	}

	if req.Hostname == "" {
		writeError(w, http.StatusBadRequest, "hostname gerekli")
		return
	}

	certSerial := auth.ExtractCertSerial(r)
	remoteIP := extractIP(r)
	now := time.Now().UTC()

	var certAgent *models.Agent
	var found models.Agent
	switch err := h.db.Where("cert_serial = ?", certSerial).First(&found).Error; {
	case err == nil:
		certAgent = &found
	case err != gorm.ErrRecordNotFound:
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	var others []models.Agent
	if req.HardwareID != "" {
		q := h.db.Where("hardware_id = ? AND status NOT IN ?", req.HardwareID,
			[]string{AgentStatusPending, AgentStatusEnrolled})
		if certAgent != nil {
			q = q.Where("id <> ?", certAgent.ID)
		}
		if err := q.Find(&others).Error; err != nil {
			writeError(w, http.StatusInternalServerError, "dahili hata")
			return
		}
	}

	decision := decideRegistration(certAgent, others)
	wasPending := certAgent != nil && certAgent.Status == AgentStatusPending
	if decision == regReject {
		if certAgent != nil && certAgent.Status == AgentStatusEnrolled {
			h.db.Model(certAgent).Update("status", "revoked") // lisans yuvasını geri ver
		}
		writeAudit(h.db, "agent", req.Hostname, "agent.register.denied", "agent", req.HardwareID,
			remoteIP, "iptal edilmiş ajan/makine yeniden kayıt denedi: serial="+certSerial)
		writeError(w, http.StatusForbidden, "bu makine iptal edilmiş; kayıt reddedildi")
		return
	}

	status := "active"
	if decision == regPending {
		status = AgentStatusPending
	} else if certAgent != nil && certAgent.Status == "blocked" {
		status = "blocked"
	}

	if certAgent == nil {
		agent := models.Agent{
			Hostname:     req.Hostname,
			IPAddress:    remoteIP,
			CertSerial:   certSerial,
			HardwareID:   req.HardwareID,
			OSVersion:    req.OSVersion,
			AgentVersion: req.AgentVersion,
			Status:       status,
			LastSeen:     now,
		}
		if err := h.db.Create(&agent).Error; err != nil {
			log.Error().Err(err).Msg("agent oluşturma hatası")
			writeError(w, http.StatusInternalServerError, "dahili hata")
			return
		}
		certAgent = &agent
		log.Info().Str("agent_id", agent.ID).Str("hostname", agent.Hostname).Msg("yeni agent kaydedildi")
	} else {
		h.db.Model(certAgent).Updates(map[string]any{
			"hostname":      req.Hostname,
			"ip_address":    remoteIP,
			"os_version":    req.OSVersion,
			"agent_version": req.AgentVersion,
			"hardware_id":   req.HardwareID,
			"status":        status,
			"last_seen":     now,
		})
	}

	if decision == regPending {
		if !wasPending {
			writeAudit(h.db, "agent", req.Hostname, "agent.register.pending", "agent", certAgent.ID,
				remoteIP, "hardware_id mevcut bir ajanla çakışıyor; admin onayı bekleniyor")
		}
		writeJSON(w, http.StatusAccepted, map[string]string{
			"agent_id": certAgent.ID, "status": AgentStatusPending,
		})
		return
	}
	writeJSON(w, http.StatusOK, registerResponse{AgentID: certAgent.ID})
}

// Approve onay bekleyen ajanı etkinleştirir. Aynı hardware_id'li eski kayıt
// varsa geçmişi (kimlik, olaylar) korumak için yeni sertifika eski kayda
// taşınır ve bekleyen satır silinir; eski sertifika artık hiçbir ajana eşleşmez.
// POST /api/v1/agents/{id}/approve
func (h *AgentHandler) Approve(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, http.StatusBadRequest, "geçersiz id")
		return
	}

	var resultID string
	err := h.db.Transaction(func(tx *gorm.DB) error {
		var pending models.Agent
		if err := tx.Where("id = ? AND status = ?", id, AgentStatusPending).First(&pending).Error; err != nil {
			return err
		}
		resultID = pending.ID
		var old models.Agent
		err := tx.Where("hardware_id = ? AND id <> ? AND status NOT IN ?", pending.HardwareID, pending.ID,
			[]string{AgentStatusPending, AgentStatusEnrolled, "revoked"}).First(&old).Error
		if pending.HardwareID == "" || err == gorm.ErrRecordNotFound {
			return tx.Model(&pending).Update("status", "active").Error
		}
		if err != nil {
			return err
		}
		if err := tx.Delete(&pending).Error; err != nil { // cert_serial benzersiz: önce sil
			return err
		}
		resultID = old.ID
		return tx.Model(&old).Updates(map[string]any{
			"cert_serial": pending.CertSerial, "status": "active", "hostname": pending.Hostname,
			"ip_address": pending.IPAddress, "os_version": pending.OSVersion,
			"agent_version": pending.AgentVersion, "last_seen": time.Now().UTC(),
		}).Error
	})
	if err == gorm.ErrRecordNotFound {
		writeError(w, http.StatusNotFound, "onay bekleyen ajan bulunamadı")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeAudit(h.db, "admin", caller.ActorID, "agent.approve", "agent", resultID,
		extractIP(r), "bekleyen ajan kaydı onaylandı")
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved", "agent_id": resultID})
}

type heartbeatRequest struct {
	AgentID string          `json:"agent_id"`
	Status  string          `json:"status"`
	Health  json.RawMessage `json:"health"`
}

func (h *AgentHandler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "kimlik doğrulama gerekli")
		return
	}

	var req heartbeatRequest
	_ = json.NewDecoder(r.Body).Decode(&req)

	now := time.Now().UTC()
	updates := map[string]any{
		"last_seen":  now,
		"status":     "active",
		"ip_address": extractIP(r),
	}

	if len(req.Health) > 2 {
		updates["health_data"] = req.Health
		updates["health_at"] = now
		h.applyAuditAnchor(claims.ActorID, req.Health, now, updates)
	}

	if err := h.db.Model(&models.Agent{}).Where("id = ?", claims.ActorID).Updates(updates).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

type auditHeadInfo struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// applyAuditAnchor heartbeat içindeki audit_head'i mevcut saklı değerle
// kıyaslar, anomali varsa alarm üretir ve yeni başlığı updates'e ekler.
//
// İki anomali türü:
//   - seq gerilemesi: gelen seq < saklı seq. Ajanın yerel audit günlüğü budanmış
//     veya sıfırlanmış olabilir (kurcalama göstergesi).
//   - hash uyuşmazlığı: aynı seq için gelen hash != saklı hash. Geçmiş bir kayıt
//     yeniden yazılmış demektir (hash zinciri kanıtı).
//
// Not: Ajan yeniden enrollment + /var/log temizliği sonrası seq meşru olarak
// sıfırlanabilir; bu da güvenlik açısından raporlanmaya değer bir sinyaldir.
func (h *AgentHandler) applyAuditAnchor(agentID string, health json.RawMessage, now time.Time, updates map[string]any) {
	var env struct {
		AuditHead auditHeadInfo `json:"audit_head"`
	}
	if err := json.Unmarshal(health, &env); err != nil {
		return
	}
	head := env.AuditHead
	if head.Seq == 0 && head.Hash == "" {
		return // ajan henüz audit_head göndermiyor (eski sürüm)
	}

	var cur models.Agent
	if err := h.db.Select("hostname", "audit_seq", "audit_hash").
		First(&cur, "id = ?", agentID).Error; err != nil {
		return
	}

	anomaly := ""
	switch {
	case head.Seq < cur.AuditSeq:
		anomaly = fmt.Sprintf("audit seq geriledi: %d -> %d (yerel günlük budanmış/sıfırlanmış olabilir)",
			cur.AuditSeq, head.Seq)
	case head.Seq == cur.AuditSeq && cur.AuditHash != "" && head.Hash != cur.AuditHash:
		anomaly = fmt.Sprintf("audit seq %d için hash değişti — geçmiş kayıt yeniden yazılmış (%s -> %s)",
			head.Seq, shortHash(cur.AuditHash), shortHash(head.Hash))
	}

	if anomaly != "" {
		h.raiseAuditAnomaly(agentID, cur.Hostname, anomaly, now)
		updates["audit_anomaly_at"] = now
	}

	updates["audit_seq"] = head.Seq
	updates["audit_hash"] = head.Hash
	updates["audit_head_at"] = now
}

// raiseAuditAnomaly kritik bir Event + Alert oluşturur (panoda görünür) ve
// yapılandırılmışsa harici alarm kanallarına iletir.
func (h *AgentHandler) raiseAuditAnomaly(agentID, hostname, reason string, now time.Time) {
	log.Error().
		Str("agent_id", agentID).
		Str("hostname", hostname).
		Str("reason", reason).
		Msg("AUDIT BÜTÜNLÜK ANOMALİSİ — ajan audit günlüğü kurcalanmış olabilir")

	details, _ := json.Marshal(map[string]string{
		"reason":   reason,
		"hostname": hostname,
	})
	event := models.Event{
		AgentID:   agentID,
		Type:      "agent_audit_anomaly",
		Severity:  "critical",
		Details:   json.RawMessage(details),
		Timestamp: now,
	}
	if err := h.db.Create(&event).Error; err != nil {
		log.Error().Err(err).Msg("audit anomali olayı kaydedilemedi")
		return
	}
	alert := models.Alert{EventID: event.ID, Severity: event.Severity}
	if err := h.db.Create(&alert).Error; err != nil {
		log.Error().Err(err).Msg("audit anomali alarmı oluşturulamadı")
		return
	}
	if h.notifier != nil {
		go h.notifier.SendAlert(alert, event)
	}
}

// shortHash uzun hash'i loglar/mesajlar için kısaltır.
func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

func (h *AgentHandler) GetHealth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var agent models.Agent
	if err := h.db.Select("id, hostname, status, last_seen, health_data, health_at").
		First(&agent, "id = ?", id).Error; err != nil {
		writeError(w, http.StatusNotFound, "agent bulunamadı")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":    agent.ID,
		"hostname":    agent.Hostname,
		"status":      agent.Status,
		"last_seen":   agent.LastSeen,
		"health_data": agent.HealthData,
		"health_at":   agent.HealthAt,
	})
}

const agentOnlineThreshold = 90 * time.Second

func (h *AgentHandler) List(w http.ResponseWriter, r *http.Request) {
	query := h.db.Preload("Group").Order("last_seen DESC")
	if gid := r.URL.Query().Get("group_id"); gid != "" {
		query = query.Where("group_id = ?", gid)
	}

	var agents []models.Agent
	if err := query.Find(&agents).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	now := time.Now().UTC()
	for i := range agents {
		if agentStatusFixed(agents[i].Status) {
			continue
		}
		if now.Sub(agents[i].LastSeen) <= agentOnlineThreshold {
			agents[i].Status = "active"
		} else {
			agents[i].Status = "inactive"
		}
	}

	writeJSON(w, http.StatusOK, agents)
}

func (h *AgentHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, http.StatusBadRequest, "geçersiz id")
		return
	}
	var agent models.Agent
	if err := h.db.Preload("Group").First(&agent, "id = ?", id).Error; err != nil {
		writeError(w, http.StatusNotFound, "agent bulunamadı")
		return
	}
	if !agentStatusFixed(agent.Status) {
		if time.Since(agent.LastSeen) <= agentOnlineThreshold {
			agent.Status = "active"
		} else {
			agent.Status = "inactive"
		}
	}

	var totalEvents, criticalEvents int64
	h.db.Model(&models.Event{}).Where("agent_id = ?", id).Count(&totalEvents)
	h.db.Model(&models.Event{}).Where("agent_id = ? AND severity = ?", id, "critical").Count(&criticalEvents)

	type typeCount struct {
		Type  string `json:"type"`
		Count int64  `json:"count"`
	}
	var byType []typeCount
	h.db.Model(&models.Event{}).
		Select("type, count(*) as count").
		Where("agent_id = ?", id).
		Group("type").Order("count DESC").Scan(&byType)

	writeJSON(w, http.StatusOK, map[string]any{
		"agent":           agent,
		"total_events":    totalEvents,
		"critical_events": criticalEvents,
		"events_by_type":  byType,
	})
}

func (h *AgentHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !isValidUUID(id) {
		writeError(w, http.StatusBadRequest, "geçersiz id")
		return
	}

	var agent models.Agent
	if err := h.db.First(&agent, "id = ?", id).Error; err != nil {
		writeError(w, http.StatusNotFound, "agent bulunamadı")
		return
	}

	var eventIDs []string
	h.db.Model(&models.Event{}).Where("agent_id = ?", id).Pluck("id", &eventIDs)
	if len(eventIDs) > 0 {
		h.db.Where("event_id IN ?", eventIDs).Delete(&models.Alert{})
	}

	h.db.Where("agent_id = ?", id).Delete(&models.Event{})

	h.db.Where("agent_id = ?", id).Delete(&models.Policy{})

	h.db.Delete(&agent)

	w.WriteHeader(http.StatusNoContent)
}

func extractIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		return forwarded
	}
	ip := r.RemoteAddr
	for i := len(ip) - 1; i >= 0; i-- {
		if ip[i] == ':' {
			return ip[:i]
		}
	}
	return ip
}

// agentStatusFixed: son görülmeye göre active/inactive türetilmeyen durumlar.
func agentStatusFixed(st string) bool {
	return st == "blocked" || st == "revoked" || st == AgentStatusPending || st == AgentStatusEnrolled
}

// AgentMayCall: durumu bu olan ajanın mTLS ajan uçlarını (olay, politika,
// heartbeat) kullanmasına izin verilir mi?
func AgentMayCall(status string) bool {
	return status != "revoked" && status != AgentStatusPending && status != AgentStatusEnrolled
}
