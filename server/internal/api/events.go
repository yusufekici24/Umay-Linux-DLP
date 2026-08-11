package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/notify"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

type Enqueuer interface {
	Enqueue(ctx context.Context, event models.Event) error
}

type EventHandler struct {
	db       *gorm.DB
	notifier *notify.Notifier
	queue    Enqueuer
}

func NewEventHandler(db *gorm.DB, notifier *notify.Notifier) *EventHandler {
	return &EventHandler{db: db, notifier: notifier}
}

func (h *EventHandler) WithQueue(q Enqueuer) *EventHandler {
	h.queue = q
	return h
}

type eventBatchRequest struct {
	AgentID string `json:"agent_id"`
	Events  []struct {
		Type      string            `json:"type"`
		Severity  string            `json:"severity"`
		Details   map[string]string `json:"details"`
		Timestamp time.Time         `json:"timestamp"`
	} `json:"events"`
}

func (h *EventHandler) Receive(w http.ResponseWriter, r *http.Request) {
	claims := auth.GetClaims(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "kimlik doğrulama gerekli")
		return
	}

	var req eventBatchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz istek gövdesi")
		return
	}

	if len(req.Events) == 0 {
		writeError(w, http.StatusBadRequest, "en az bir olay gerekli")
		return
	}
	if len(req.Events) > 100 {
		writeError(w, http.StatusBadRequest, "en fazla 100 olay gönderilebilir")
		return
	}

	agentID := claims.ActorID
	saved := 0

	for _, e := range req.Events {
		if !isValidEventType(e.Type) || !isValidSeverity(e.Severity) {
			continue
		}

		detailsJSON, _ := json.Marshal(e.Details)
		event := models.Event{
			AgentID:   agentID,
			Type:      e.Type,
			Severity:  e.Severity,
			Details:   json.RawMessage(detailsJSON),
			Timestamp: e.Timestamp,
		}
		if event.Timestamp.IsZero() {
			event.Timestamp = time.Now().UTC()
		}

		if h.queue != nil {

			if err := h.queue.Enqueue(r.Context(), event); err != nil {
				log.Error().Err(err).Msg("olay kuyruğa eklenemedi, senkron işleniyor")
				h.processSyncEvent(r.Context(), event)
			}
		} else {

			h.processSyncEvent(r.Context(), event)
		}
		saved++
	}

	writeJSON(w, http.StatusOK, map[string]int{"saved": saved})
}

func (h *EventHandler) processSyncEvent(_ context.Context, event models.Event) {
	if err := h.db.Create(&event).Error; err != nil {
		log.Error().Err(err).Msg("olay kaydedilemedi")
		return
	}
	if event.Severity == "critical" {
		alert := models.Alert{EventID: event.ID, Severity: event.Severity}
		if err := h.db.Create(&alert).Error; err == nil {
			go h.notifier.SendAlert(alert, event)
		}
	}
}

func (h *EventHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	query := h.db.Model(&models.Event{})

	if agentID := q.Get("agent_id"); agentID != "" {
		if !isValidUUID(agentID) {
			writeError(w, http.StatusBadRequest, "geçersiz agent_id")
			return
		}
		query = query.Where("agent_id = ?", agentID)
	}
	if eventType := q.Get("type"); eventType != "" {
		if !validLen(eventType, 64) {
			writeError(w, http.StatusBadRequest, "geçersiz tür")
			return
		}
		query = query.Where("type = ?", eventType)
	}
	if severity := q.Get("severity"); severity != "" {
		if !inEnum(severity, "info", "warning", "critical") {
			writeError(w, http.StatusBadRequest, "geçersiz önem derecesi")
			return
		}
		query = query.Where("severity = ?", severity)
	}
	if from := q.Get("from"); from != "" {
		if t, err := time.Parse(time.RFC3339, from); err == nil {
			query = query.Where("timestamp >= ?", t)
		}
	}
	if to := q.Get("to"); to != "" {
		if t, err := time.Parse(time.RFC3339, to); err == nil {
			query = query.Where("timestamp <= ?", t)
		}
	}

	if search := sanitizeSearch(q.Get("search"), 200); search != "" {
		like := "%" + search + "%"
		query = query.Where("type ILIKE ? OR details::text ILIKE ?", like, like)
	}

	limit := clampLimit(q.Get("limit"), 50, 500)
	offset := clampOffset(q.Get("offset"))

	// Toplam sayı sayfalama için header'da döner; gövde geriye uyumlu
	// şekilde düz dizi kalır.
	var total int64
	if err := query.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	var events []models.Event
	if err := query.Order("timestamp DESC").Limit(limit).Offset(offset).Find(&events).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}

	w.Header().Set("X-Total-Count", strconv.FormatInt(total, 10))
	writeJSON(w, http.StatusOK, events)
}

// deadLetterQueue worker havuzunun operasyonel yüzeyi — Enqueuer'ı sağlayan
// somut tip destekliyorsa dead-letter uçları etkinleşir.
type deadLetterQueue interface {
	DeadLetterDepth(ctx context.Context) (int64, error)
	RequeueDeadLetters(ctx context.Context, max int) (int, error)
}

func (h *EventHandler) DeadLetterStatus(w http.ResponseWriter, r *http.Request) {
	dlq, ok := h.queue.(deadLetterQueue)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"available": false, "depth": 0})
		return
	}
	depth, err := dlq.DeadLetterDepth(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "kuyruk durumu okunamadı")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"available": true, "depth": depth})
}

func (h *EventHandler) DeadLetterRequeue(w http.ResponseWriter, r *http.Request) {
	dlq, ok := h.queue.(deadLetterQueue)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "worker havuzu etkin değil")
		return
	}
	moved, err := dlq.RequeueDeadLetters(r.Context(), 1000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "yeniden kuyruğa alma başarısız")
		return
	}
	if claims := auth.GetClaims(r.Context()); claims != nil {
		writeAudit(h.db, "admin", claims.ActorID, "dead_letter_requeue", "events", "",
			r.RemoteAddr, "requeued="+strconv.Itoa(moved))
	}
	writeJSON(w, http.StatusOK, map[string]int{"requeued": moved})
}

// indexDeadLetterQueue arama indeksine yazılamayan olayların operasyonel yüzeyi.
type indexDeadLetterQueue interface {
	IndexDeadDepth(ctx context.Context) (int64, error)
	RequeueIndexDeadLetters(ctx context.Context, max int) (int, error)
}

// IndexDeadLetterRequeue tüm denemeleri tükenmiş olayları yeniden indeksleme
// takvimine alır (OpenSearch kesintisi giderildikten sonra operatör tetikler).
func (h *EventHandler) IndexDeadLetterRequeue(w http.ResponseWriter, r *http.Request) {
	dlq, ok := h.queue.(indexDeadLetterQueue)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "worker havuzu etkin değil")
		return
	}
	moved, err := dlq.RequeueIndexDeadLetters(r.Context(), 5000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "yeniden kuyruğa alma başarısız")
		return
	}
	if claims := auth.GetClaims(r.Context()); claims != nil {
		writeAudit(h.db, "admin", claims.ActorID, "index_dead_letter_requeue", "events", "",
			r.RemoteAddr, "requeued="+strconv.Itoa(moved))
	}
	writeJSON(w, http.StatusOK, map[string]int{"requeued": moved})
}

func isValidEventType(t string) bool {
	valid := map[string]bool{
		"file_access": true, "file_transfer": true,
		"usb_connect": true, "usb_transfer": true,
		"network_upload":      true,
		"clipboard_sensitive": true,
		"ocr_sensitive_data":  true,
		"email_sensitive":     true, "email_sent": true, "email_client_active": true,
		"print_job": true, "print_sensitive": true,
		"screenshot_attempt": true, "risky_process": true,
		"agent_command_result": true,
		"agent_audit_anomaly":  true,
		"command_executed":     true,
		"file_quarantined":     true,
	}
	return valid[t]
}

func isValidSeverity(s string) bool {
	return s == "info" || s == "warning" || s == "critical"
}
