package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/version"
	"gorm.io/gorm"
)

type ReportHandler struct {
	db *gorm.DB
}

func NewReportHandler(db *gorm.DB) *ReportHandler {
	return &ReportHandler{db: db}
}

func (h *ReportHandler) Dashboard(w http.ResponseWriter, r *http.Request) {
	var (
		totalAgents    int64
		activeAgents   int64
		totalEvents    int64
		totalAlerts    int64
		openAlerts     int64
		criticalEvents int64
	)

	h.db.Model(&models.Agent{}).Count(&totalAgents)
	h.db.Model(&models.Agent{}).Where("status = 'active' AND last_seen > ?",
		time.Now().Add(-5*time.Minute)).Count(&activeAgents)
	h.db.Model(&models.Event{}).Count(&totalEvents)
	h.db.Model(&models.Alert{}).Count(&totalAlerts)
	h.db.Model(&models.Alert{}).Where("acknowledged = false").Count(&openAlerts)
	h.db.Model(&models.Event{}).Where("severity = 'critical'").Count(&criticalEvents)

	hourlyTrend := h.getHourlyTrend(24)

	typeDist := h.getEventTypeDistribution(7)

	topAgents := h.getTopAgents(5)

	var recentAlerts []models.Alert
	h.db.Preload("Event").Where("acknowledged = false").
		Order("created_at DESC").Limit(10).Find(&recentAlerts)

	writeJSON(w, http.StatusOK, map[string]any{
		"summary": map[string]any{
			"total_agents":    totalAgents,
			"active_agents":   activeAgents,
			"total_events":    totalEvents,
			"total_alerts":    totalAlerts,
			"open_alerts":     openAlerts,
			"critical_events": criticalEvents,
			"server_version":  version.String(),
			"generated_at":    time.Now().UTC(),
		},
		"hourly_trend":      hourlyTrend,
		"type_distribution": typeDist,
		"top_agents":        topAgents,
		"recent_alerts":     recentAlerts,
	})
}

func (h *ReportHandler) EventSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))

	type row struct {
		Type     string `json:"type"`
		Severity string `json:"severity"`
		Count    int64  `json:"count"`
	}

	var rows []row
	h.db.Model(&models.Event{}).
		Select("type, severity, count(*) as count").
		Where("timestamp BETWEEN ? AND ?", from, to).
		Group("type, severity").
		Order("count DESC").
		Scan(&rows)

	writeJSON(w, http.StatusOK, map[string]any{
		"period": map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"rows":   rows,
	})
}

func (h *ReportHandler) UserActivityReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))
	agentID := q.Get("agent_id")

	query := h.db.Model(&models.Event{}).
		Select("agent_id, type, count(*) as count, max(timestamp) as last_seen").
		Where("timestamp BETWEEN ? AND ?", from, to).
		Group("agent_id, type").
		Order("count DESC")

	if agentID != "" {
		query = query.Where("agent_id = ?", agentID)
	}

	type row struct {
		AgentID  string    `json:"agent_id"`
		Type     string    `json:"type"`
		Count    int64     `json:"count"`
		LastSeen time.Time `json:"last_seen"`
	}
	var rows []row
	query.Scan(&rows)

	writeJSON(w, http.StatusOK, map[string]any{
		"period": map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"rows":   rows,
	})
}

func (h *ReportHandler) ComplianceReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))

	sensitiveTypes := []string{"ocr_sensitive_data", "clipboard_sensitive", "email_sensitive", "print_sensitive"}

	var sensitiveCount int64
	h.db.Model(&models.Event{}).
		Where("type IN ? AND timestamp BETWEEN ? AND ?", sensitiveTypes, from, to).
		Count(&sensitiveCount)

	var totalAlertsInPeriod int64
	var acknowledgedAlerts int64
	h.db.Model(&models.Alert{}).Where("created_at BETWEEN ? AND ?", from, to).Count(&totalAlertsInPeriod)
	h.db.Model(&models.Alert{}).Where("acknowledged = true AND created_at BETWEEN ? AND ?", from, to).Count(&acknowledgedAlerts)

	var activeAgents int64
	h.db.Model(&models.Agent{}).Where("status = 'active'").Count(&activeAgents)

	var totalAgents int64
	h.db.Model(&models.Agent{}).Count(&totalAgents)

	type avgRow struct {
		AvgMinutes float64
	}
	var avg avgRow
	h.db.Model(&models.Alert{}).
		Select("AVG(EXTRACT(EPOCH FROM (acknowledged_at - created_at))/60) as avg_minutes").
		Where("acknowledged = true AND created_at BETWEEN ? AND ?", from, to).
		Scan(&avg)

	ackRate := 0.0
	if totalAlertsInPeriod > 0 {
		ackRate = float64(acknowledgedAlerts) / float64(totalAlertsInPeriod) * 100
	}

	agentCoverage := 0.0
	if totalAgents > 0 {
		agentCoverage = float64(activeAgents) / float64(totalAgents) * 100
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"period": map[string]string{
			"from": from.Format(time.RFC3339),
			"to":   to.Format(time.RFC3339),
		},
		"kvkk_sensitive_events": sensitiveCount,
		"total_alerts":          totalAlertsInPeriod,
		"acknowledged_alerts":   acknowledgedAlerts,
		"alert_ack_rate_pct":    fmt.Sprintf("%.1f", ackRate),
		"avg_response_time_min": fmt.Sprintf("%.1f", avg.AvgMinutes),
		"active_agents":         activeAgents,
		"total_agents":          totalAgents,
		"agent_coverage_pct":    fmt.Sprintf("%.1f", agentCoverage),
		"iso27001": map[string]string{
			"A.8.15_logging":    "Aktif",
			"A.8.16_monitoring": "Aktif",
			"A.8.24_crypto":     "TLS 1.3 + mTLS",
			"A.5.33_records":    "PostgreSQL audit_log",
		},
	})
}

func (h *ReportHandler) ExportEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))
	format := q.Get("format")
	if format == "" {
		format = "json"
	}

	limit := 10000
	if l := q.Get("limit"); l != "" {
		if n, _ := strconv.Atoi(l); n > 0 && n <= 50000 {
			limit = n
		}
	}

	var events []models.Event
	evQuery := h.db.Where("timestamp BETWEEN ? AND ?", from, to)
	if rule := q.Get("rule_description"); rule != "" {
		evQuery = evQuery.Where("details->>'rule_description' = ?", rule)
	}
	evQuery.Order("timestamp DESC").Limit(limit).Find(&events)

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(
			`attachment; filename="dlp-events-%s.csv"`, time.Now().Format("20060102-150405")))

		cw := csv.NewWriter(w)
		cw.Write([]string{"id", "agent_id", "type", "severity", "timestamp", "details"})
		for _, e := range events {
			cw.Write([]string{
				e.ID, e.AgentID, e.Type, e.Severity,
				e.Timestamp.Format(time.RFC3339),
				string(e.Details),
			})
		}
		cw.Flush()
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(
		`attachment; filename="dlp-events-%s.json"`, time.Now().Format("20060102-150405")))
	json.NewEncoder(w).Encode(map[string]any{
		"exported_at": time.Now().UTC(),
		"count":       len(events),
		"events":      events,
	})
}

func (h *ReportHandler) ExportAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))
	format := q.Get("format")
	if format == "" {
		format = "json"
	}

	var alerts []models.Alert
	h.db.Preload("Event").
		Where("created_at BETWEEN ? AND ?", from, to).
		Order("created_at DESC").
		Limit(10000).
		Find(&alerts)

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(
			`attachment; filename="dlp-alerts-%s.csv"`, time.Now().Format("20060102-150405")))

		cw := csv.NewWriter(w)
		cw.Write([]string{"id", "event_id", "severity", "acknowledged", "ack_by", "ack_at", "created_at"})
		for _, a := range alerts {
			ackAt := ""
			if a.AcknowledgedAt != nil {
				ackAt = a.AcknowledgedAt.Format(time.RFC3339)
			}
			cw.Write([]string{
				a.ID, a.EventID, a.Severity,
				strconv.FormatBool(a.Acknowledged),
				a.AcknowledgedBy, ackAt,
				a.CreatedAt.Format(time.RFC3339),
			})
		}
		cw.Flush()
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"exported_at": time.Now().UTC(),
		"count":       len(alerts),
		"alerts":      alerts,
	})
}

func (h *ReportHandler) ByRule(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))
	agentID := q.Get("agent_id")

	type row struct {
		RuleDescription string `json:"rule_description" gorm:"column:rule_description"`
		Count           int64  `json:"count"`
	}

	query := h.db.Model(&models.Event{}).
		Select("details->>'rule_description' as rule_description, count(*) as count").
		Where("timestamp BETWEEN ? AND ?", from, to).
		Where("details->>'rule_description' IS NOT NULL AND details->>'rule_description' != ''").
		Group("details->>'rule_description'").
		Order("count DESC").
		Limit(50)

	if agentID != "" {
		query = query.Where("agent_id = ?", agentID)
	}
	if groupID := q.Get("group_id"); groupID != "" {
		ids := h.agentIDsInGroup(groupID)
		if len(ids) == 0 {
			ids = []string{"00000000-0000-0000-0000-000000000000"}
		}
		query = query.Where("agent_id IN ?", ids)
	}

	var rows []row
	query.Scan(&rows)

	if rows == nil {
		rows = []row{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"period": map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"rows":   rows,
	})
}

func (h *ReportHandler) agentIDsInGroup(groupID string) []string {
	var ids []string
	h.db.Model(&models.Agent{}).Where("group_id = ?", groupID).Pluck("id", &ids)
	return ids
}

var sensitiveTypeDefs = []struct{ Key, Label, Color string }{
	{"tckn", "TC Kimlik No", "#ef4444"},
	{"credit_card", "Kredi Kartı", "#f59e0b"},
	{"iban_tr", "IBAN", "#3b82f6"},
	{"vkn", "Vergi No", "#8b5cf6"},
	{"email", "E-posta", "#22c55e"},
	{"passport_tr", "Pasaport", "#ec4899"},
	{"ipv4_private", "Dahili IP", "#14b8a6"},
}

func (h *ReportHandler) SensitiveDataTypes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))

	var agentIDs []string
	groupFilter := false
	if gid := q.Get("group_id"); gid != "" {
		if _, err := strconv.Atoi(gid); err != nil {
			writeError(w, http.StatusBadRequest, "geçersiz group_id")
			return
		}
		agentIDs = h.agentIDsInGroup(gid)
		groupFilter = true
	}

	type typeRow struct {
		Key   string `json:"key"`
		Label string `json:"label"`
		Color string `json:"color"`
		Count int64  `json:"count"`
	}
	rows := make([]typeRow, 0, len(sensitiveTypeDefs))
	var total int64
	for _, t := range sensitiveTypeDefs {
		var count int64
		query := h.db.Model(&models.Event{}).
			Where("timestamp BETWEEN ? AND ?", from, to).
			Where("details->>'match_types' LIKE ?", "%"+t.Key+"%")
		if groupFilter {
			if len(agentIDs) == 0 {
				count = 0
			} else {
				query.Where("agent_id IN ?", agentIDs).Count(&count)
			}
		} else {
			query.Count(&count)
		}
		rows = append(rows, typeRow{Key: t.Key, Label: t.Label, Color: t.Color, Count: count})
		total += count
	}

	type actionRow struct {
		Action string `json:"action"`
		Count  int64  `json:"count"`
	}
	actions := make([]actionRow, 0, 4)
	for _, a := range []string{"block", "alert", "notify", "log"} {
		var count int64
		aq := h.db.Model(&models.Event{}).
			Where("timestamp BETWEEN ? AND ?", from, to).
			Where("details->>'action_taken' = ?", a)
		if groupFilter && len(agentIDs) > 0 {
			aq = aq.Where("agent_id IN ?", agentIDs)
		} else if groupFilter {
			aq = aq.Where("1 = 0")
		}
		aq.Count(&count)
		actions = append(actions, actionRow{Action: a, Count: count})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"period":  map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"total":   total,
		"types":   rows,
		"actions": actions,
	})
}

func (h *ReportHandler) ByGroup(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := parseDateRange(q.Get("from"), q.Get("to"))

	var groups []models.AgentGroup
	h.db.Order("name").Find(&groups)

	type groupReport struct {
		GroupID        uint   `json:"group_id"`
		GroupName      string `json:"group_name"`
		AgentCount     int64  `json:"agent_count"`
		TotalEvents    int64  `json:"total_events"`
		CriticalEvents int64  `json:"critical_events"`
	}

	rows := make([]groupReport, 0, len(groups)+1)
	for _, g := range groups {
		ids := h.agentIDsInGroup(fmt.Sprintf("%d", g.ID))
		gr := groupReport{GroupID: g.ID, GroupName: g.Name, AgentCount: int64(len(ids))}
		if len(ids) > 0 {
			h.db.Model(&models.Event{}).
				Where("agent_id IN ? AND timestamp BETWEEN ? AND ?", ids, from, to).
				Count(&gr.TotalEvents)
			h.db.Model(&models.Event{}).
				Where("agent_id IN ? AND severity = ? AND timestamp BETWEEN ? AND ?", ids, "critical", from, to).
				Count(&gr.CriticalEvents)
		}
		rows = append(rows, gr)
	}

	var ungrouped []string
	h.db.Model(&models.Agent{}).Where("group_id IS NULL").Pluck("id", &ungrouped)
	if len(ungrouped) > 0 {
		gr := groupReport{GroupID: 0, GroupName: "(Gruba atanmamış)", AgentCount: int64(len(ungrouped))}
		h.db.Model(&models.Event{}).
			Where("agent_id IN ? AND timestamp BETWEEN ? AND ?", ungrouped, from, to).
			Count(&gr.TotalEvents)
		h.db.Model(&models.Event{}).
			Where("agent_id IN ? AND severity = ? AND timestamp BETWEEN ? AND ?", ungrouped, "critical", from, to).
			Count(&gr.CriticalEvents)
		rows = append(rows, gr)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"period": map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"rows":   rows,
	})
}

func (h *ReportHandler) dailyTrend(cond string, arg any, from, to time.Time) []map[string]any {
	type row struct {
		Day   string `json:"day"`
		Count int64  `json:"count"`
	}
	var rows []row
	h.db.Model(&models.Event{}).
		Select("to_char(timestamp, 'YYYY-MM-DD') as day, count(*) as count").
		Where(cond+" AND timestamp BETWEEN ? AND ?", arg, from, to).
		Group("day").Order("day").Scan(&rows)
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{"day": r.Day, "count": r.Count})
	}
	return out
}

func (h *ReportHandler) AgentReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	agentID := q.Get("agent_id")
	if !isValidUUID(agentID) {
		writeError(w, http.StatusBadRequest, "geçersiz agent_id")
		return
	}
	from, to := parseDateRange(q.Get("from"), q.Get("to"))

	var agent models.Agent
	if err := h.db.Select("id, hostname, ip_address, os_version, agent_version, status, last_seen").First(&agent, "id = ?", agentID).Error; err != nil {
		writeError(w, http.StatusNotFound, "ajan bulunamadı")
		return
	}

	var total, critical int64
	h.db.Model(&models.Event{}).Where("agent_id = ? AND timestamp BETWEEN ? AND ?", agentID, from, to).Count(&total)
	h.db.Model(&models.Event{}).Where("agent_id = ? AND severity = ? AND timestamp BETWEEN ? AND ?", agentID, "critical", from, to).Count(&critical)

	type typeRow struct {
		Type  string `json:"type"`
		Count int64  `json:"count"`
	}
	var byType []typeRow
	h.db.Model(&models.Event{}).Select("type, count(*) as count").
		Where("agent_id = ? AND timestamp BETWEEN ? AND ?", agentID, from, to).
		Group("type").Order("count DESC").Scan(&byType)

	type ruleRow struct {
		RuleDescription string `json:"rule_description" gorm:"column:rule_description"`
		Count           int64  `json:"count"`
	}
	var byRule []ruleRow
	h.db.Model(&models.Event{}).
		Select("details->>'rule_description' as rule_description, count(*) as count").
		Where("agent_id = ? AND timestamp BETWEEN ? AND ? AND details->>'rule_description' IS NOT NULL AND details->>'rule_description' != ''", agentID, from, to).
		Group("details->>'rule_description'").Order("count DESC").Limit(20).Scan(&byRule)

	writeJSON(w, http.StatusOK, map[string]any{
		"period":          map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"agent":           agent,
		"total_events":    total,
		"critical_events": critical,
		"events_by_type":  byType,
		"events_by_rule":  byRule,
		"trend":           h.dailyTrend("agent_id = ?", agentID, from, to),
	})
}

func (h *ReportHandler) RuleReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rule := sanitizeSearch(q.Get("rule"), 300)
	if rule == "" {
		writeError(w, http.StatusBadRequest, "kural (rule) gerekli")
		return
	}
	from, to := parseDateRange(q.Get("from"), q.Get("to"))

	var total int64
	h.db.Model(&models.Event{}).Where("details->>'rule_description' = ? AND timestamp BETWEEN ? AND ?", rule, from, to).Count(&total)

	type agentRow struct {
		AgentID  string `json:"agent_id"`
		Hostname string `json:"hostname"`
		Count    int64  `json:"count"`
	}
	var byAgent []agentRow
	h.db.Model(&models.Event{}).
		Select("events.agent_id, agents.hostname, count(*) as count").
		Joins("LEFT JOIN agents ON agents.id = events.agent_id").
		Where("events.details->>'rule_description' = ? AND events.timestamp BETWEEN ? AND ?", rule, from, to).
		Group("events.agent_id, agents.hostname").Order("count DESC").Scan(&byAgent)

	type sevRow struct {
		Severity string `json:"severity"`
		Count    int64  `json:"count"`
	}
	var bySeverity []sevRow
	h.db.Model(&models.Event{}).Select("severity, count(*) as count").
		Where("details->>'rule_description' = ? AND timestamp BETWEEN ? AND ?", rule, from, to).
		Group("severity").Scan(&bySeverity)

	writeJSON(w, http.StatusOK, map[string]any{
		"period":          map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"rule":            rule,
		"total_events":    total,
		"events_by_agent": byAgent,
		"by_severity":     bySeverity,
		"trend":           h.dailyTrend("details->>'rule_description' = ?", rule, from, to),
	})
}

func (h *ReportHandler) getHourlyTrend(hours int) []map[string]any {
	result := make([]map[string]any, 0, hours)
	now := time.Now().UTC().Truncate(time.Hour)

	for i := hours - 1; i >= 0; i-- {
		start := now.Add(-time.Duration(i+1) * time.Hour)
		end := now.Add(-time.Duration(i) * time.Hour)

		var count int64
		h.db.Model(&models.Event{}).
			Where("timestamp BETWEEN ? AND ?", start, end).
			Count(&count)

		result = append(result, map[string]any{
			"hour":  start.Format("15:04"),
			"count": count,
		})
	}
	return result
}

func (h *ReportHandler) getEventTypeDistribution(days int) []map[string]any {
	since := time.Now().AddDate(0, 0, -days)

	type row struct {
		Type  string `json:"type"`
		Count int64  `json:"count"`
	}
	var rows []row
	h.db.Model(&models.Event{}).
		Select("type, count(*) as count").
		Where("timestamp > ?", since).
		Group("type").
		Order("count DESC").
		Scan(&rows)

	result := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		result = append(result, map[string]any{"type": r.Type, "count": r.Count})
	}
	return result
}

func (h *ReportHandler) getTopAgents(limit int) []map[string]any {
	since := time.Now().AddDate(0, 0, -7)

	type row struct {
		AgentID  string `json:"agent_id"`
		Hostname string `json:"hostname"`
		Count    int64  `json:"count"`
	}
	var rows []row
	h.db.Model(&models.Event{}).
		Select("events.agent_id, agents.hostname, count(*) as count").
		Joins("LEFT JOIN agents ON agents.id = events.agent_id").
		Where("events.timestamp > ?", since).
		Group("events.agent_id, agents.hostname").
		Order("count DESC").
		Limit(limit).
		Scan(&rows)

	result := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		result = append(result, map[string]any{
			"agent_id": r.AgentID,
			"hostname": r.Hostname,
			"count":    r.Count,
		})
	}
	return result
}

func parseDateRange(fromStr, toStr string) (time.Time, time.Time) {
	to := time.Now().UTC()
	from := to.AddDate(0, 0, -7)

	if t, err := time.Parse(time.RFC3339, fromStr); err == nil {
		from = t
	}
	if t, err := time.Parse(time.RFC3339, toStr); err == nil {
		to = t
	}
	return from, to
}
