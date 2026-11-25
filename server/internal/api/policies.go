package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/ws"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

type agentPolicy struct {
	Version    int             `json:"version"`
	Rules      json.RawMessage `json:"rules"`
	Exclusions json.RawMessage `json:"exclusions"`
	UpdatedAt  time.Time       `json:"updated_at"`

	MaskSensitiveData bool `json:"mask_sensitive_data"`

	// FeatureFlags izleme bayraklarını (usb_monitoring, command_auditing, ...)
	// içerir. Ajan her policy fetch'inde (açılış + invalidate) bunları uygular;
	// böylece yeniden başlatmada güncel ayarı sunucudan öğrenir. Sunucuya
	// ulaşılamazsa ajan son bilinen (diske yazılmış) ayarı kullanır.
	FeatureFlags map[string]bool `json:"feature_flags,omitempty"`

	// USBControl USB aygıt denetimi (usb_control ayarı, doğrulanmış JSON).
	USBControl json.RawMessage `json:"usb_control,omitempty"`

	// Fingerprints korunan doküman parmak izleri. Boş liste de gönderilir
	// (tümü silindiyse ajan yerel veritabanını temizlemeli) — bu yüzden
	// omitempty YOK.
	Fingerprints []map[string]any `json:"fingerprints"`
}

type PolicyHandler struct {
	db  *gorm.DB
	hub *ws.Hub
}

func NewPolicyHandler(db *gorm.DB, hub *ws.Hub) *PolicyHandler {
	return &PolicyHandler{db: db, hub: hub}
}

type policyRequest struct {
	Name       string          `json:"name"`
	AgentID    *string         `json:"agent_id"`
	GroupID    *uint           `json:"group_id"`
	Rules      json.RawMessage `json:"rules"`
	Exclusions json.RawMessage `json:"exclusions"`
	Enabled    bool            `json:"enabled"`
}

const (
	maxPolicyNameRunes  = 128
	maxPolicyJSONBytes  = 256 * 1024
	maxPolicyArrayItems = 500
)

// validatePolicyInput politika Create/Update için ortak girdi doğrulaması yapar.
// Adı temizler; kurallar/hariç tutmaların geçerli, sınırlı boyutta JSON dizisi
// olmasını ve agent_id'nin (varsa) UUID olmasını zorlar. msg boşsa girdi
// geçerlidir. Girdi doğrulaması olmadan bu uçlar sızma testlerinde çöp veriyle
// (aşırı uzun ad, devasa/ bozuk jsonb) doldurulabiliyordu.
func validatePolicyInput(req *policyRequest) (name string, rules, excls json.RawMessage, msg string) {
	name, ok := validName(req.Name, maxPolicyNameRunes)
	if !ok {
		return "", nil, nil, "politika adı gerekli (en fazla 128 karakter)"
	}
	if !validJSONArray(req.Rules, maxPolicyJSONBytes, maxPolicyArrayItems) {
		return "", nil, nil, "kurallar geçerli bir JSON dizisi olmalı (en fazla 500 öğe)"
	}
	excls = req.Exclusions
	if len(excls) == 0 {
		excls = json.RawMessage("[]")
	} else if !validJSONArray(excls, maxPolicyJSONBytes, maxPolicyArrayItems) {
		return "", nil, nil, "hariç tutmalar geçerli bir JSON dizisi olmalı (en fazla 500 öğe)"
	}
	if req.AgentID != nil && *req.AgentID != "" && !isValidUUID(*req.AgentID) {
		return "", nil, nil, "geçersiz agent_id"
	}
	return name, req.Rules, excls, ""
}

func (h *PolicyHandler) List(w http.ResponseWriter, r *http.Request) {
	var policies []models.Policy
	if err := h.db.Order("updated_at DESC").Find(&policies).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeJSON(w, http.StatusOK, policies)
}

func (h *PolicyHandler) Create(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())

	var req policyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name, rules, excls, msg := validatePolicyInput(&req)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if overResourceCap(h.db, &models.Policy{}, maxPolicies) {
		writeError(w, http.StatusConflict, "politika sayısı üst sınıra ulaştı; kullanılmayan politikaları silin")
		return
	}
	policy := models.Policy{
		Name:       name,
		AgentID:    req.AgentID,
		GroupID:    req.GroupID,
		Rules:      rules,
		Exclusions: excls,
		Enabled:    req.Enabled,
		Version:    1,
		UpdatedBy:  claims.ActorID,
	}
	if err := h.db.Create(&policy).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "politika oluşturulamadı")
		return
	}

	writeAudit(h.db, "admin", claims.ActorID, "policy.create", "policy",
		strconv.Itoa(int(policy.ID)), extractIP(r), "politika oluşturuldu: "+policy.Name)

	h.pushPolicies()
	writeJSON(w, http.StatusCreated, policy)
}

func (h *PolicyHandler) Update(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz id")
		return
	}

	var policy models.Policy
	if err := h.db.First(&policy, id).Error; err != nil {
		writeError(w, http.StatusNotFound, "politika bulunamadı")
		return
	}

	var req policyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name, rules, excls, msg := validatePolicyInput(&req)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	h.db.Model(&policy).Updates(map[string]any{
		"name":       name,
		"agent_id":   req.AgentID,
		"group_id":   req.GroupID,
		"rules":      rules,
		"exclusions": excls,
		"enabled":    req.Enabled,
		"version":    policy.Version + 1,
		"updated_by": claims.ActorID,
	})

	writeAudit(h.db, "admin", claims.ActorID, "policy.update", "policy",
		idStr, extractIP(r), "politika güncellendi: "+policy.Name)

	h.pushPolicies()
	writeJSON(w, http.StatusOK, policy)
}

func (h *PolicyHandler) Delete(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz id")
		return
	}

	var policy models.Policy
	if err := h.db.First(&policy, id).Error; err != nil {
		writeError(w, http.StatusNotFound, "politika bulunamadı")
		return
	}

	if err := h.db.Delete(&models.Policy{}, id).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "politika silinemedi")
		return
	}

	writeAudit(h.db, "admin", claims.ActorID, "policy.delete", "policy",
		idStr, extractIP(r), "politika silindi: "+policy.Name)

	h.pushPolicies()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "politika silindi"})
}

func (h *PolicyHandler) GetActive(w http.ResponseWriter, r *http.Request) {
	agentID := r.URL.Query().Get("agent_id")

	var groupID *uint
	if agentID != "" {
		var agent models.Agent
		if err := h.db.Select("group_id").Where("id = ?", agentID).First(&agent).Error; err == nil {
			groupID = agent.GroupID
		}
	}

	conditions := []string{"((agent_id IS NULL OR agent_id = '') AND group_id IS NULL)"}
	args := []any{}
	if agentID != "" {
		conditions = append(conditions, "agent_id = ?")
		args = append(args, agentID)
	}
	if groupID != nil {
		conditions = append(conditions, "group_id = ?")
		args = append(args, *groupID)
	}
	whereClause := "enabled = true AND (" + strings.Join(conditions, " OR ") + ")"

	var policies []models.Policy
	if err := h.db.Where(whereClause, args...).Order("updated_at DESC").Find(&policies).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	merged := mergePolicies(policies)

	merged.MaskSensitiveData = h.getBoolSetting("data_masking_enabled", true)
	merged.FeatureFlags = featureFlagsFromSettings(h.db)
	var usbSetting models.AppSetting
	if err := h.db.Where("key = ?", "usb_control").First(&usbSetting).Error; err == nil &&
		validateUSBControl(usbSetting.Value) == nil {
		merged.USBControl = json.RawMessage(usbSetting.Value)
	}
	merged.Fingerprints = fingerprintEntriesForAgents(h.db)
	if merged.Fingerprints == nil {
		merged.Fingerprints = []map[string]any{}
	}
	// Geçiş: 1.3.0+ ajan imzalı zarfı ?signed=1 ile ister ve imzasız yanıtı REDDEDER
	// (format seçimi bu yüzden güvenliği düşürmez). <=1.2.x ajanlar zarfı politika
	// sanıp boş kural setiyle körleşeceği için onlara eski düz biçim verilir.
	// shortcut: eski biçim filo 1.3'e geçince (1.4.0'da) kaldırılmalı.
	if r.URL.Query().Get("signed") != "1" {
		log.Warn().Str("agent_id", agentID).Msg("eski ajan imzasız (eski biçim) politika aldı; ajanı 1.3.0+'a güncelleyin")
		writeJSON(w, http.StatusOK, merged)
		return
	}
	writeJSON(w, http.StatusOK, signPolicyEnvelope(agentID, merged, time.Now().UTC()))
}

// policyEnvelope imzalı politika zarfı (O12). Payload bayt-tam taşınır (base64)
// ki imza yeniden-serileştirme farklarından etkilenmesin. version zarf sürümüdür
// ve KESİNLİKLE monoton artan (üretim anının mikrosaniyesi): politika satırı
// silindiğinde/kapsam değiştiğinde birleşik Version düşebildiği için ajan onu
// geri-alma (rollback) kontrolünde kullanamaz.
type policyEnvelope struct {
	Payload   string    `json:"payload"`
	AgentID   string    `json:"agent_id"`
	Version   int64     `json:"version"`
	IssuedAt  time.Time `json:"issued_at"`
	Signature string    `json:"signature"`
	PublicKey string    `json:"public_key"`
}

func signPolicyEnvelope(agentID string, p agentPolicy, now time.Time) any {
	if controlSigner == nil {
		return p // yalnızca testler; ajan imzasız politikayı reddeder
	}
	payload, _ := json.Marshal(p)
	version := now.UnixMicro()
	return policyEnvelope{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		AgentID:   agentID,
		Version:   version,
		IssuedAt:  now,
		Signature: controlSigner.SignPolicy(agentID, version, now, payload),
		PublicKey: controlSigner.PublicKeyB64(),
	}
}

func (h *PolicyHandler) getBoolSetting(key string, def bool) bool {
	var s models.AppSetting
	if err := h.db.Where("key = ?", key).First(&s).Error; err != nil {
		return def
	}
	switch s.Value {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return def
	}
}

func (h *PolicyHandler) pushPolicies() {
	msg, _ := json.Marshal(map[string]string{"type": "policy_invalidate"})
	h.hub.Broadcast(msg)
}

func mergePolicies(policies []models.Policy) agentPolicy {
	var allRules []json.RawMessage
	var allExclusions []json.RawMessage
	maxVersion := 0
	var latestUpdated time.Time

	for _, p := range policies {
		if p.Version > maxVersion {
			maxVersion = p.Version
		}
		if p.UpdatedAt.After(latestUpdated) {
			latestUpdated = p.UpdatedAt
		}
		var rules []json.RawMessage
		if err := json.Unmarshal(p.Rules, &rules); err == nil {
			allRules = append(allRules, rules...)
		}
		var excls []json.RawMessage
		if err := json.Unmarshal(p.Exclusions, &excls); err == nil {
			allExclusions = append(allExclusions, excls...)
		}
	}

	if allRules == nil {
		allRules = []json.RawMessage{}
	}
	if allExclusions == nil {
		allExclusions = []json.RawMessage{}
	}
	rulesJSON, _ := json.Marshal(allRules)
	exclJSON, _ := json.Marshal(allExclusions)
	return agentPolicy{
		Version:    maxVersion,
		Rules:      rulesJSON,
		Exclusions: exclJSON,
		UpdatedAt:  latestUpdated,
	}
}
