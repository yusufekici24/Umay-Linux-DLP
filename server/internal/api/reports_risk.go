package api

import (
	"net/http"
	"time"
)

// Kullanıcı risk skoru (UEBA-lite): olayları kullanıcı bazında ağırlıklı
// puanlar. Amaç "en riskli kullanıcılar kim?" sorusuna hızlı yanıt vermek.
//
// Puanlama: her olay severity ve uygulanan aksiyona göre ağırlıklandırılır.
// Kullanıcı kimliği event details->>'user' alanından gelir; boşsa 'bilinmiyor'
// altında toplanır (yine de görünür kalır).
const (
	riskWeightCritical = 10
	riskWeightWarning  = 4
	riskWeightInfo     = 1
	// Aksiyon çarpanı: block edilen davranış alert/notify'dan daha ciddidir.
	riskBlockBonus  = 5
	riskAlertBonus  = 2
	riskWindowDays  = 30
	riskTopUserRows = 20
)

func (h *ReportHandler) UserRiskReport(w http.ResponseWriter, r *http.Request) {
	from, to := parseDateRange(r.URL.Query().Get("from"), r.URL.Query().Get("to"))

	// PostgreSQL tarafında tek geçişte skor: severity ağırlığı + aksiyon bonusu.
	// COALESCE(NULLIF(...)) boş kullanıcıyı 'bilinmiyor'a indirger.
	type row struct {
		User           string    `json:"user"`
		Score          int64     `json:"score"`
		TotalEvents    int64     `json:"total_events"`
		CriticalEvents int64     `json:"critical_events"`
		BlockedEvents  int64     `json:"blocked_events"`
		DistinctAgents int64     `json:"distinct_agents"`
		LastSeen       time.Time `json:"last_seen"`
	}

	var rows []row
	h.db.Raw(`
		SELECT
			COALESCE(NULLIF(details->>'user', ''), 'bilinmiyor') AS user,
			SUM(
				CASE severity
					WHEN 'critical' THEN ?
					WHEN 'warning'  THEN ?
					ELSE ?
				END
				+ CASE details->>'action_taken'
					WHEN 'block' THEN ?
					WHEN 'alert' THEN ?
					ELSE 0
				END
			) AS score,
			COUNT(*) AS total_events,
			COUNT(*) FILTER (WHERE severity = 'critical') AS critical_events,
			COUNT(*) FILTER (WHERE details->>'action_taken' = 'block') AS blocked_events,
			COUNT(DISTINCT agent_id) AS distinct_agents,
			MAX(timestamp) AS last_seen
		FROM events
		WHERE timestamp BETWEEN ? AND ?
		GROUP BY 1
		ORDER BY score DESC
		LIMIT ?`,
		riskWeightCritical, riskWeightWarning, riskWeightInfo,
		riskBlockBonus, riskAlertBonus,
		from, to, riskTopUserRows,
	).Scan(&rows)

	// Bant etiketi (panel renklendirmesi için). Eşikler mutlak skora göre.
	type outRow struct {
		row
		Level string `json:"level"`
	}
	out := make([]outRow, 0, len(rows))
	for _, rw := range rows {
		out = append(out, outRow{row: rw, Level: riskLevel(rw.Score)})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"period": map[string]string{"from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)},
		"weights": map[string]int{
			"critical": riskWeightCritical, "warning": riskWeightWarning, "info": riskWeightInfo,
			"block_bonus": riskBlockBonus, "alert_bonus": riskAlertBonus,
		},
		"users": out,
	})
}

func riskLevel(score int64) string {
	switch {
	case score >= 200:
		return "critical"
	case score >= 80:
		return "high"
	case score >= 25:
		return "medium"
	default:
		return "low"
	}
}
