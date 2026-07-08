package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/notify"
	"gorm.io/gorm"
)

type AlertHandler struct {
	db       *gorm.DB
	notifier *notify.Notifier
}

func NewAlertHandler(db *gorm.DB, notifier *notify.Notifier) *AlertHandler {
	return &AlertHandler{db: db, notifier: notifier}
}

func (h *AlertHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	query := h.db.Model(&models.Alert{}).Preload("Event").Order("created_at DESC")

	if ack := q.Get("acknowledged"); ack == "false" {
		query = query.Where("acknowledged = false")
	} else if ack == "true" {
		query = query.Where("acknowledged = true")
	}

	if severity := q.Get("severity"); severity != "" {
		if !inEnum(severity, "info", "warning", "critical") {
			writeError(w, http.StatusBadRequest, "geçersiz önem derecesi")
			return
		}
		query = query.Where("severity = ?", severity)
	}

	if status := q.Get("status"); status != "" {
		if !inEnum(status, "open", "investigating", "resolved", "false_positive") {
			writeError(w, http.StatusBadRequest, "geçersiz durum")
			return
		}
		query = query.Where("status = ?", status)
	}
	if assignee := q.Get("assigned_to"); assignee != "" {
		if !validLen(assignee, 128) {
			writeError(w, http.StatusBadRequest, "geçersiz atama filtresi")
			return
		}
		query = query.Where("assigned_to = ?", assignee)
	}

	var alerts []models.Alert
	if err := query.Limit(clampLimit(q.Get("limit"), 100, 500)).Find(&alerts).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeJSON(w, http.StatusOK, alerts)
}

// UpdateTriage alarmın triyaj durumunu (status/atama/çözüm) günceller.
func (h *AlertHandler) UpdateTriage(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	alertID := r.PathValue("id")

	var alert models.Alert
	if err := h.db.First(&alert, "id = ?", alertID).Error; err != nil {
		writeError(w, http.StatusNotFound, "alarm bulunamadı")
		return
	}

	var req struct {
		Status     *string `json:"status"`
		AssignedTo *string `json:"assigned_to"`
		Resolution *string `json:"resolution"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek gövdesi")
		return
	}

	updates := map[string]any{}
	if req.Status != nil {
		if !inEnum(*req.Status, "open", "investigating", "resolved", "false_positive") {
			writeError(w, http.StatusBadRequest, "geçersiz durum")
			return
		}
		updates["status"] = *req.Status
		now := time.Now().UTC()
		who := h.usernameOf(claims.ActorID)
		// Durum geçişleri bağımlı alanları TUTARLI tutar: aksi halde bir alarm
		// "açık" ama "çözülmüş/onaylanmış" gibi çelişkili bir durumda kalabilir.
		switch *req.Status {
		case "resolved", "false_positive":
			// Sonlandırıldı → çözüldü + onaylandı.
			updates["resolved_by"] = who
			updates["resolved_at"] = now
			updates["acknowledged"] = true
			if !alert.Acknowledged {
				updates["acknowledged_by"] = who
				updates["acknowledged_at"] = now
			}
		case "investigating":
			// İncelemeye alındı → onaylandı ama artık çözülmüş değil.
			updates["resolved_by"] = ""
			updates["resolved_at"] = nil
			updates["acknowledged"] = true
			if !alert.Acknowledged {
				updates["acknowledged_by"] = who
				updates["acknowledged_at"] = now
			}
		case "open":
			// Yeniden açıldı → tüm çözüm/onay izlerini temizle (aksi halde
			// "açık ama onaylanmış" tutarsızlığı oluşur).
			updates["resolved_by"] = ""
			updates["resolved_at"] = nil
			updates["acknowledged"] = false
			updates["acknowledged_by"] = ""
			updates["acknowledged_at"] = nil
		}
	}
	if req.AssignedTo != nil {
		if !validLen(*req.AssignedTo, 128) {
			writeError(w, http.StatusBadRequest, "geçersiz atama")
			return
		}
		updates["assigned_to"] = *req.AssignedTo
	}
	if req.Resolution != nil {
		if !validLen(*req.Resolution, 2000) {
			writeError(w, http.StatusBadRequest, "çözüm notu çok uzun")
			return
		}
		updates["resolution"] = *req.Resolution
	}
	if len(updates) == 0 {
		writeError(w, http.StatusBadRequest, "güncellenecek alan yok")
		return
	}

	if err := h.db.Model(&alert).Updates(updates).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "güncellenemedi")
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "alert.triage", "alert", alertID,
		extractIP(r), "triyaj güncellendi")
	h.db.First(&alert, "id = ?", alertID)
	writeJSON(w, http.StatusOK, alert)
}

// ListComments alarmın triyaj notlarını döndürür.
func (h *AlertHandler) ListComments(w http.ResponseWriter, r *http.Request) {
	alertID := r.PathValue("id")
	var comments []models.AlertComment
	if err := h.db.Where("alert_id = ?", alertID).Order("created_at ASC").Find(&comments).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	writeJSON(w, http.StatusOK, comments)
}

// AddComment alarma bir triyaj notu ekler.
func (h *AlertHandler) AddComment(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	alertID := r.PathValue("id")

	var exists int64
	h.db.Model(&models.Alert{}).Where("id = ?", alertID).Count(&exists)
	if exists == 0 {
		writeError(w, http.StatusNotFound, "alarm bulunamadı")
		return
	}

	var req struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Body) == 0 {
		writeError(w, http.StatusBadRequest, "yorum metni gerekli")
		return
	}
	if !validLen(req.Body, 2000) {
		writeError(w, http.StatusBadRequest, "yorum çok uzun")
		return
	}

	comment := models.AlertComment{
		AlertID: alertID,
		Author:  h.usernameOf(claims.ActorID),
		Body:    req.Body,
	}
	if err := h.db.Create(&comment).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "yorum kaydedilemedi")
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "alert.comment", "alert", alertID, extractIP(r), "")
	writeJSON(w, http.StatusCreated, comment)
}

func (h *AlertHandler) usernameOf(actorID string) string {
	var user models.AdminUser
	if err := h.db.Select("username").First(&user, "id = ?", actorID).Error; err == nil {
		return user.Username
	}
	return actorID
}

func (h *AlertHandler) Acknowledge(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	alertID := r.PathValue("id")

	var alert models.Alert
	if err := h.db.First(&alert, "id = ?", alertID).Error; err != nil {
		writeError(w, http.StatusNotFound, "alarm bulunamadı")
		return
	}

	username := claims.ActorID
	var user models.AdminUser
	if err := h.db.Select("username").First(&user, "id = ?", claims.ActorID).Error; err == nil {
		username = user.Username
	}

	now := time.Now().UTC()
	ackUpdates := map[string]any{
		"acknowledged":    true,
		"acknowledged_by": username,
		"acknowledged_at": now,
	}
	// Onaylamak = incelemeye almak: açık alarm 'investigating'e geçer. Aksi
	// halde alarm "açık" kalıp "onaylanmış" olur (açık filtresinde görünmeye
	// devam eder) — triyaj durumuyla çelişir.
	if alert.Status == "open" || alert.Status == "" {
		ackUpdates["status"] = "investigating"
	}
	h.db.Model(&alert).Updates(ackUpdates)

	writeAudit(h.db, "admin", claims.ActorID, "alert.acknowledge", "alert", alertID,
		extractIP(r), "alarm onaylandı: severity="+alert.Severity)

	// Güncel alarmı döndür (istemci durumu tazelesin).
	h.db.First(&alert, "id = ?", alertID)
	writeJSON(w, http.StatusOK, alert)
}

func (h *AlertHandler) SendEmail(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	alertID := r.PathValue("id")

	if h.notifier == nil {
		writeError(w, http.StatusServiceUnavailable, "bildirim servisi yapılandırılmamış")
		return
	}

	var alert models.Alert
	if err := h.db.Preload("Event").First(&alert, "id = ?", alertID).Error; err != nil {
		writeError(w, http.StatusNotFound, "alarm bulunamadı")
		return
	}

	var req struct {
		Recipients []string `json:"recipients"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	event := models.Event{}
	if alert.Event != nil {
		event = *alert.Event
	}
	subject := fmt.Sprintf("[LinuxDLP] %s alarm — %s", alert.Severity, event.Type)
	body := notify.BuildAlertBody(alert, event)

	var err error
	if len(req.Recipients) > 0 {
		err = h.notifier.SendEmailToRecipients(req.Recipients, subject, body)
	} else {
		err = h.notifier.SendEmailDynamic(subject, body)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "e-posta gönderilemedi: "+err.Error())
		return
	}

	writeAudit(h.db, "admin", claims.ActorID, "alert.email", "alert", alertID,
		extractIP(r), "alarm e-posta ile gönderildi")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "e-posta gönderildi"})
}

func (h *AlertHandler) TestEmail(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	if h.notifier == nil {
		writeError(w, http.StatusServiceUnavailable, "bildirim servisi yapılandırılmamış")
		return
	}
	err := h.notifier.SendEmailDynamic(
		"[LinuxDLP] SMTP Test E-postası",
		"Bu bir test e-postasıdır. LinuxDLP SMTP yapılandırmanız çalışıyor.\r\n\r\nGönderim zamanı: "+time.Now().Format(time.RFC3339))
	if err != nil {
		writeError(w, http.StatusBadGateway, "test e-postası gönderilemedi: "+err.Error())
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "notify.test_email", "settings", "",
		extractIP(r), "SMTP test e-postası gönderildi")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "test e-postası gönderildi"})
}

func (h *AlertHandler) TestWebhook(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	if h.notifier == nil {
		writeError(w, http.StatusServiceUnavailable, "bildirim servisi yapılandırılmamış")
		return
	}
	if err := h.notifier.TestWebhook(); err != nil {
		writeError(w, http.StatusBadGateway, "test webhook gönderilemedi: "+err.Error())
		return
	}
	writeAudit(h.db, "admin", claims.ActorID, "notify.test_webhook", "settings", "",
		extractIP(r), "webhook testi gönderildi")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "test webhook gönderildi"})
}
