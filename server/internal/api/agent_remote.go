package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/ctrlsign"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/ws"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

type AgentRemoteHandler struct {
	db  *gorm.DB
	hub *ws.Hub
}

func NewAgentRemoteHandler(db *gorm.DB, hub *ws.Hub) *AgentRemoteHandler {
	return &AgentRemoteHandler{db: db, hub: hub}
}

type commandRequest struct {
	DownloadURL string `json:"download_url,omitempty"`
	ExpectedSHA string `json:"expected_sha256,omitempty"`
	TargetVer   string `json:"target_version,omitempty"`
	// Signature: 'make agent-sign' çıktısındaki Ed25519 imzası. Ajan, gömülü
	// release public key ile (target_version + expected_sha256) imzasını
	// doğrulamadan binary'yi DEĞİŞTİRMEZ (fail-closed). İmzasız update reddedilir.
	Signature string `json:"signature,omitempty"`
}

// controlSigner kontrol imza anahtarı (O12); main açılışta SetControlSigner ile
// bağlar. nil ise (yalnızca testler) komutlar imzasız üretilir ve ajan reddeder.
var controlSigner *ctrlsign.Signer

func SetControlSigner(s *ctrlsign.Signer) { controlSigner = s }

// ControlPublicKeyB64 enrollment yanıtı ve politika zarfı için pin edilecek anahtar.
func ControlPublicKeyB64() string {
	if controlSigner == nil {
		return ""
	}
	return controlSigner.PublicKeyB64()
}

// buildCommandPayload tüm agent komut mesajlarını tek noktadan üretir ve HEDEF
// AJANA özel imzalar (agent_id imzaya dahil: başka ajana ait komut oynatılamaz).
// command_id ve issued_at HER komuta eklenir (replay/tazelik). update için imza
// ve indirme alanları da eklenir; target karantina komutlarının stored kimliğidir.
func buildCommandPayload(agentID, cmd, commandID string, req *commandRequest, target string) []byte {
	issued := time.Now().UTC()
	msg := map[string]any{
		"type":       "agent_command",
		"command":    cmd,
		"command_id": commandID,
		"issued_at":  issued,
		"agent_id":   agentID,
	}
	c := ctrlsign.Command{AgentID: agentID, Command: cmd, CommandID: commandID, IssuedAt: issued, Target: target}
	if target != "" {
		msg["target"] = target
	}
	if req != nil {
		if req.DownloadURL != "" {
			msg["download_url"] = req.DownloadURL
			c.DownloadURL = req.DownloadURL
		}
		if req.ExpectedSHA != "" {
			msg["expected_sha256"] = req.ExpectedSHA
			c.ExpectedSHA = req.ExpectedSHA
		}
		if req.TargetVer != "" {
			msg["target_version"] = req.TargetVer
			c.TargetVer = req.TargetVer
		}
		if req.Signature != "" {
			msg["signature"] = req.Signature
			c.ReleaseSig = req.Signature
		}
	}
	if controlSigner != nil {
		msg["ctrl_sig"] = controlSigner.SignCommand(c)
	}
	payload, _ := json.Marshal(msg)
	return payload
}

type commandResponse struct {
	CommandID string `json:"command_id"`
	Delivered bool   `json:"delivered"`
	Message   string `json:"message"`
}

func (h *AgentRemoteHandler) Restart(w http.ResponseWriter, r *http.Request) {
	h.sendCommand(w, r, "restart", nil)
}

func (h *AgentRemoteHandler) ReloadConfig(w http.ResponseWriter, r *http.Request) {
	h.sendCommand(w, r, "reload_config", nil)
}

func (h *AgentRemoteHandler) Shutdown(w http.ResponseWriter, r *http.Request) {
	h.sendCommand(w, r, "shutdown", nil)
}

func (h *AgentRemoteHandler) ReportHealth(w http.ResponseWriter, r *http.Request) {
	h.sendCommand(w, r, "report_health", nil)
}

func (h *AgentRemoteHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req commandRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if msg := validateUpdateRequest(&req); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	h.sendCommand(w, r, "update", &req)
}

// validateUpdateRequest update komutu için zorunlu alanları kontrol eder. Boş
// dönerse istek geçerlidir. target_version ve signature ZORUNLUDUR çünkü ajan
// imzayı (target_version + expected_sha256) üzerinde doğrular; eksik olursa ajan
// güncellemeyi zaten reddeder (fail-closed) — hatayı admin'e burada erkenden bildir.
func validateUpdateRequest(req *commandRequest) string {
	switch {
	case req.DownloadURL == "":
		return "download_url zorunlu"
	case req.ExpectedSHA == "":
		return "expected_sha256 zorunlu"
	case req.TargetVer == "":
		return "target_version zorunlu (imza bu sürüme bağlanır)"
	case req.Signature == "":
		return "signature zorunlu — imzasız güncelleme ajan tarafından reddedilir ('make agent-sign' çıktısını kullanın)"
	}
	return ""
}

func (h *AgentRemoteHandler) BroadcastRestart(w http.ResponseWriter, r *http.Request) {
	agents := h.hub.ConnectedAgents()
	commandID := uuid.New().String()

	delivered := 0
	for _, id := range agents {
		if h.hub.SendToAgent(id, buildCommandPayload(id, "restart", commandID, nil, "")) {
			delivered++
		}
	}

	claims := auth.GetClaims(r.Context())
	h.recordAudit(claims, "agent_broadcast_restart", "", commandID, r)

	writeJSON(w, http.StatusOK, map[string]any{
		"command_id":      commandID,
		"connected_count": len(agents),
		"delivered_count": delivered,
	})
}

func (h *AgentRemoteHandler) GroupRestart(w http.ResponseWriter, r *http.Request) {
	h.groupCommand(w, r, "restart", nil)
}

func (h *AgentRemoteHandler) GroupUpdate(w http.ResponseWriter, r *http.Request) {
	var req commandRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if msg := validateUpdateRequest(&req); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	h.groupCommand(w, r, "update", &req)
}

func (h *AgentRemoteHandler) groupCommand(w http.ResponseWriter, r *http.Request, cmd string, req *commandRequest) {
	groupID := r.PathValue("id")
	if groupID == "" {
		writeError(w, http.StatusBadRequest, "grup id zorunlu")
		return
	}

	var agentIDs []string
	h.db.Model(&models.Agent{}).Where("group_id = ?", groupID).Pluck("id", &agentIDs)
	if len(agentIDs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"total_count":     0,
			"delivered_count": 0,
			"message":         "grupta ajan yok",
		})
		return
	}

	commandID := uuid.New().String()

	delivered := 0
	for _, id := range agentIDs {
		if h.hub.IsConnected(id) && h.hub.SendToAgent(id, buildCommandPayload(id, cmd, commandID, req, "")) {
			delivered++
		}
	}

	claims := auth.GetClaims(r.Context())
	h.recordAudit(claims, fmt.Sprintf("group_%s", cmd), groupID, commandID, r)
	log.Info().
		Str("group_id", groupID).
		Str("command", cmd).
		Int("total", len(agentIDs)).
		Int("delivered", delivered).
		Str("by", claimsActor(claims)).
		Msg("grup toplu komutu gönderildi")

	writeJSON(w, http.StatusOK, map[string]any{
		"command_id":      commandID,
		"total_count":     len(agentIDs),
		"delivered_count": delivered,
		"message":         fmt.Sprintf("%d/%d ajana komut iletildi", delivered, len(agentIDs)),
	})
}

func (h *AgentRemoteHandler) sendCommand(w http.ResponseWriter, r *http.Request, cmd string, req *commandRequest) {
	agentID := r.PathValue("id")
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "agent id zorunlu")
		return
	}

	var agent models.Agent
	if err := h.db.Select("id", "hostname", "status").
		Where("id = ?", agentID).First(&agent).Error; err != nil {
		writeError(w, http.StatusNotFound, "agent bulunamadı")
		return
	}

	if !h.hub.IsConnected(agentID) {
		writeJSON(w, http.StatusAccepted, commandResponse{
			Delivered: false,
			Message:   "agent şu anda bağlı değil — bir sonraki bağlantıda komut tekrarlanabilir",
		})
		return
	}

	commandID := uuid.New().String()
	payload := buildCommandPayload(agentID, cmd, commandID, req, "")

	delivered := h.hub.SendToAgent(agentID, payload)
	if !delivered {
		writeError(w, http.StatusServiceUnavailable, "komut iletilemedi (kanal dolu)")
		return
	}

	claims := auth.GetClaims(r.Context())
	h.recordAudit(claims, fmt.Sprintf("agent_%s", cmd), agentID, commandID, r)

	log.Info().
		Str("agent_id", agentID).
		Str("hostname", agent.Hostname).
		Str("command", cmd).
		Str("command_id", commandID).
		Str("by", claimsActor(claims)).
		Msg("agent komutu gönderildi")

	writeJSON(w, http.StatusOK, commandResponse{
		CommandID: commandID,
		Delivered: true,
		Message:   "komut iletildi",
	})
}

// QuarantineList agent'ın karantinaya aldığı dosyaları listeler. Veri mevcut
// olaylardan türetilir (block_result=quarantined) — ayrı akış/yoğunluk yok.
func (h *AgentRemoteHandler) QuarantineList(w http.ResponseWriter, r *http.Request) {
	agentID := r.PathValue("id")
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "agent id zorunlu")
		return
	}

	var events []models.Event
	h.db.Where("agent_id = ? AND details->>'block_result' = ?", agentID, "quarantined").
		Order("timestamp DESC").Limit(500).Find(&events)

	type item struct {
		QuarantineID  string    `json:"quarantine_id"`
		OriginalPath  string    `json:"original_path"`
		MatchTypes    string    `json:"match_types"`
		RuleID        string    `json:"rule_id"`
		EventType     string    `json:"event_type"`
		QuarantinedAt time.Time `json:"quarantined_at"`
	}
	items := make([]item, 0, len(events))
	for _, e := range events {
		var d map[string]string
		_ = json.Unmarshal(e.Details, &d)
		if d["quarantine_id"] == "" {
			continue // eski olaylar (quarantine_id eklenmeden önce)
		}
		items = append(items, item{
			QuarantineID:  d["quarantine_id"],
			OriginalPath:  d["path"],
			MatchTypes:    d["match_types"],
			RuleID:        d["rule_id"],
			EventType:     e.Type,
			QuarantinedAt: e.Timestamp,
		})
	}
	writeJSON(w, http.StatusOK, items)
}

// QuarantineRestore karantinadaki dosyayı orijinal yerine geri aldırır.
func (h *AgentRemoteHandler) QuarantineRestore(w http.ResponseWriter, r *http.Request) {
	h.sendQuarantineCommand(w, r, "quarantine_restore")
}

// QuarantineDelete karantinadaki dosyayı kalıcı sildirir.
func (h *AgentRemoteHandler) QuarantineDelete(w http.ResponseWriter, r *http.Request) {
	h.sendQuarantineCommand(w, r, "quarantine_delete")
}

func (h *AgentRemoteHandler) sendQuarantineCommand(w http.ResponseWriter, r *http.Request, cmd string) {
	agentID := r.PathValue("id")
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "agent id zorunlu")
		return
	}
	var body struct {
		Stored string `json:"stored"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if !validLen(body.Stored, 256) || body.Stored == "" {
		writeError(w, http.StatusBadRequest, "stored (karantina id) zorunlu")
		return
	}

	if !h.hub.IsConnected(agentID) {
		writeJSON(w, http.StatusAccepted, commandResponse{
			Delivered: false,
			Message:   "agent bağlı değil — işlem ertelendi",
		})
		return
	}

	commandID := uuid.New().String()
	payload := buildCommandPayload(agentID, cmd, commandID, nil, body.Stored)

	delivered := h.hub.SendToAgent(agentID, payload)
	if !delivered {
		writeError(w, http.StatusServiceUnavailable, "komut iletilemedi (kanal dolu)")
		return
	}

	claims := auth.GetClaims(r.Context())
	h.recordAudit(claims, fmt.Sprintf("agent_%s", cmd), agentID, commandID, r)
	log.Info().
		Str("agent_id", agentID).
		Str("command", cmd).
		Str("stored", body.Stored).
		Str("by", claimsActor(claims)).
		Msg("karantina komutu gönderildi")

	writeJSON(w, http.StatusOK, commandResponse{
		CommandID: commandID,
		Delivered: true,
		Message:   "komut iletildi",
	})
}

func (h *AgentRemoteHandler) recordAudit(claims *auth.Claims, action, resourceID, commandID string, r *http.Request) {
	actor := claimsActor(claims)
	logEntry := models.AuditLog{
		ActorType:  "admin",
		ActorID:    actor,
		Action:     action,
		Resource:   "agent",
		ResourceID: resourceID,
		IPAddress:  extractIP(r),
		Details:    fmt.Sprintf(`{"command_id":"%s"}`, commandID),
		Timestamp:  time.Now().UTC(),
	}
	h.db.Create(&logEntry)
}

func claimsActor(c *auth.Claims) string {
	if c == nil {
		return "system"
	}
	return c.ActorID
}
