package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/kerb"
	"github.com/linuxdlp/server/internal/secret"
	"github.com/linuxdlp/server/internal/ws"
	"gorm.io/gorm"
)

type SettingsHandler struct {
	db   *gorm.DB
	hub  *ws.Hub
	kerb *kerb.Provider
}

func NewSettingsHandler(db *gorm.DB, hub *ws.Hub) *SettingsHandler {
	return &SettingsHandler{db: db, hub: hub}
}

func (h *SettingsHandler) WithKerberos(p *kerb.Provider) *SettingsHandler {
	h.kerb = p
	return h
}

var policyAffectingSettings = map[string]bool{
	"data_masking_enabled": true,
	"usb_control":          true,
}

var vidPIDRe = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$`)

// validateUSBControl usb_control ayarının (JSON) şemasını doğrular. Ajan yanlış
// biçimli ayarı yok sayar; burada panelden hatalı değer girişi engellenir.
func validateUSBControl(v string) error {
	var c struct {
		Mode      string `json:"mode"`
		Allowlist []struct {
			VIDPID string `json:"vid_pid"`
			Serial string `json:"serial"`
		} `json:"allowlist"`
		USBWrite     string `json:"usb_write"`
		FanotifyFail string `json:"fanotify_fail"`
		TimeoutMs    int    `json:"fanotify_timeout_ms"`
	}
	if err := json.Unmarshal([]byte(v), &c); err != nil {
		return err
	}
	switch c.Mode {
	case "off", "audit", "block_unlisted", "readonly_unlisted":
	default:
		return fmt.Errorf("geçersiz mode")
	}
	if len(c.Allowlist) > 500 {
		return fmt.Errorf("izin listesi çok uzun")
	}
	for _, e := range c.Allowlist {
		if !vidPIDRe.MatchString(e.VIDPID) || len(e.Serial) > 128 {
			return fmt.Errorf("geçersiz vid_pid/serial: %q", e.VIDPID)
		}
	}
	if c.USBWrite != "" && c.USBWrite != "allow" && c.USBWrite != "block" {
		return fmt.Errorf("geçersiz usb_write")
	}
	if c.FanotifyFail != "" && c.FanotifyFail != "open" && c.FanotifyFail != "closed" {
		return fmt.Errorf("geçersiz fanotify_fail")
	}
	if c.TimeoutMs < 0 || c.TimeoutMs > 5000 {
		return fmt.Errorf("geçersiz fanotify_timeout_ms")
	}
	return nil
}

const settingMask = "********"

// maskSetting sır değerini API yanıtında maskeler. Bayrak yerine anahtar
// listesine de bakılır: eski kurulumlarda webhook_headers satırı Encrypted=false
// ile oluşmuş olabilir (düz metin değer bir sonraki kayıtta şifrelenir).
func maskSetting(key, val string, encrypted bool) string {
	if (encrypted || secret.IsSecretKey(key)) && val != "" {
		return settingMask
	}
	return val
}

func (h *SettingsHandler) List(w http.ResponseWriter, r *http.Request) {
	var settings []models.AppSetting
	if err := h.db.Order("key").Find(&settings).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	out := make([]map[string]any, 0, len(settings))
	for _, s := range settings {
		val := maskSetting(s.Key, s.Value, s.Encrypted)
		out = append(out, map[string]any{
			"key":       s.Key,
			"value":     val,
			"encrypted": s.Encrypted || secret.IsSecretKey(s.Key),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *SettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())

	var body map[string]string
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body) > 200 {
		writeError(w, http.StatusBadRequest, "tek istekte çok fazla ayar")
		return
	}

	readonly := map[string]bool{"server_version": true}
	changed := []string{}

	for key, value := range body {
		if readonly[key] {
			continue
		}
		// Anahtar/değer boyut sınırı: aşırı büyük değerlerle DB'yi şişirmeyi
		// engelle. Yalnızca mevcut anahtarlar güncellenir (yeni satır eklenmez).
		if len(key) > 128 || len(value) > 16384 {
			writeError(w, http.StatusBadRequest, "ayar anahtarı veya değeri çok uzun: "+key)
			return
		}
		if key == "usb_control" {
			if err := validateUSBControl(value); err != nil {
				writeError(w, http.StatusBadRequest, "usb_control geçersiz: "+err.Error())
				return
			}
		}
		// Hassas anahtarlar: maskeyi DB'ye yazma (mevcut sırrı koru), aksi halde
		// düz metni AES-256-GCM ile şifreleyerek sakla.
		isSecret := secret.IsSecretKey(key)
		if isSecret {
			if value == settingMask {
				continue
			}
			value = secret.EncryptSecret(value)
		}
		upd := map[string]any{"value": value}
		if isSecret {
			// Eski satırlarda (örn. webhook_headers) bayrak false olabilir.
			upd["encrypted"] = true
		}
		if err := h.db.Model(&models.AppSetting{}).
			Where("key = ?", key).
			Updates(upd).Error; err != nil {
			writeError(w, http.StatusInternalServerError, "ayar güncellenemedi: "+key)
			return
		}
		changed = append(changed, key)
	}

	if len(changed) > 0 {
		writeAudit(h.db, "admin", caller.ActorID, "settings.update", "settings", "",
			extractIP(r), "güncellenen ayarlar: "+strings.Join(changed, ", "))
	}

	if h.hub != nil {
		for _, key := range changed {
			if policyAffectingSettings[key] {
				msg, _ := json.Marshal(map[string]string{"type": "policy_invalidate"})
				h.hub.Broadcast(msg)
				break
			}
		}
		// feature_* ayarlarından biri değiştiyse, izleme bayraklarını ajanlara
		// yayınla (USB/komut izleme gibi özelliklerin runtime aç/kapası). Ajan
		// feature_flags_update'i MERGE eder; gönderilmeyen bayrak eski değerini korur.
		for _, key := range changed {
			if strings.HasPrefix(key, "feature_") {
				h.broadcastFeatureFlags()
				break
			}
		}
	}

	if h.kerb != nil {
		if v, ok := body["kerberos_enabled"]; ok {
			h.kerb.SetEnabled(v == "true" || v == "1" || v == "on")
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// broadcastFeatureFlags tüm feature_* ayarlarını okuyup ajanlara
// feature_flags_update mesajı yayınlar. Ayar anahtarı "feature_usb_monitoring"
// → ajan bayrağı "usb_monitoring" (feature_ öneki soyulur; ajan flagSet json
// adlarıyla eşleşir). Değer "true"/"1"/"on" → açık.
func (h *SettingsHandler) broadcastFeatureFlags() {
	flags := featureFlagsFromSettings(h.db)
	if len(flags) == 0 {
		return
	}
	msg, _ := json.Marshal(map[string]any{"type": "feature_flags_update", "flags": flags})
	h.hub.Broadcast(msg)
}

// featureFlagsFromSettings tüm feature_* ayarlarını ajan bayrak adlarına
// (feature_ öneki soyulmuş) çevirir. Hem WS broadcast'i hem policy/active
// yanıtı bunu kullanır. Değer "true"/"1"/"on" → açık.
func featureFlagsFromSettings(db *gorm.DB) map[string]bool {
	var settings []models.AppSetting
	if err := db.Where("key LIKE ?", "feature_%").Find(&settings).Error; err != nil {
		return nil
	}
	flags := make(map[string]bool, len(settings))
	for _, s := range settings {
		name := strings.TrimPrefix(s.Key, "feature_")
		flags[name] = s.Value == "true" || s.Value == "1" || s.Value == "on"
	}
	return flags
}

func (h *SettingsHandler) Get(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	var s models.AppSetting
	if err := h.db.Where("key = ?", key).First(&s).Error; err != nil {
		writeError(w, http.StatusNotFound, "ayar bulunamadı")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": s.Key, "value": maskSetting(s.Key, s.Value, s.Encrypted)})
}
