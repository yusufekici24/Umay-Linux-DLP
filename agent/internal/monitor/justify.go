package monitor

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/linuxdlp/agent/internal/localnotify"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

// Justify (gerekçe) eylemi: kullanıcının hassas işlemi bir gerekçe girerek
// sürdürmesine izin verir; gerekçe olayla birlikte sunucuya kaydedilir
// (KVKK/ISO 27001 hesap verebilirlik). Sistem ajanı diyaloğu doğrudan açamaz,
// bu yüzden localnotify köprüsü üzerinden per-user daemon'a delege edilir.

const justifyTimeout = 90 * time.Second

var justifyReporter *reporter.Reporter

// SetJustifyReporter gerekçe olaylarının gönderileceği reporter'ı ayarlar
// (ajan açılışında bir kez çağrılır).
func SetJustifyReporter(rep *reporter.Reporter) {
	justifyReporter = rep
}

// requestJustification kullanıcıya gerekçe istemi gösterir ve yanıtı asenkron
// bekleyip ayrı bir olay olarak raporlar. Çağıran bloklanmaz.
func requestJustification(eventType apitypes.EventType, rule *apitypes.PolicyRule, details map[string]string) {
	id := randomID()
	details["justification_id"] = id
	details["justification_status"] = "pending"

	// Yanıt arka planda beklenir; kopyayı al ki asıl details değişmesin.
	captured := map[string]string{}
	for k, v := range details {
		captured[k] = v
	}

	uid, known := eventUID(details)
	if !known {
		captured["justification_status"] = "unavailable"
		go emitJustifyResult(eventType, captured)
		return
	}
	ch, delivered := localNotify.Justify(uid, localnotify.JustifyRequest{
		ID:    id,
		Title: "LinuxDLP — Gerekçe Gerekli",
		Body:  notifyBody(apitypes.ActionJustify, rule, details),
		Path:  details["path"],
	})
	if !delivered { // kullanıcının oturumunda daemon yok
		captured["justification_status"] = "unavailable"
		go emitJustifyResult(eventType, captured)
		return
	}
	go waitForJustification(id, ch, eventType, captured)
}

func waitForJustification(id string, ch <-chan localnotify.JustifyResponse, eventType apitypes.EventType, details map[string]string) {
	select {
	case <-time.After(justifyTimeout):
		localNotify.CancelJustify(id)
		details["justification_status"] = "timeout"
	case resp := <-ch:
		if resp.Provided && resp.Justification != "" {
			details["justification_status"] = "provided"
			details["justification"] = truncate(resp.Justification, 500)
		} else {
			details["justification_status"] = "declined"
		}
	}
	emitJustifyResult(eventType, details)
}

func emitJustifyResult(eventType apitypes.EventType, details map[string]string) {
	if justifyReporter == nil {
		return
	}
	// Gerekçe verilmediyse/iptal/zaman aşımı → kritik (denetim için).
	severity := apitypes.SeverityWarning
	if details["justification_status"] != "provided" {
		severity = apitypes.SeverityCritical
	}
	justifyReporter.Send(apitypes.Event{
		Type:      eventType,
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
	log.Info().
		Str("status", details["justification_status"]).
		Str("path", details["path"]).
		Msg("gerekçe sonucu raporlandı")
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
