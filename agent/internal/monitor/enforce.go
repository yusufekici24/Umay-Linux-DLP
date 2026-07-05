package monitor

import (
	"os"

	"github.com/linuxdlp/agent/internal/quarantine"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

func enforceBlock(eventType apitypes.EventType, details map[string]string) {
	if details == nil {
		return
	}
	path := details["path"]

	switch eventType {
	case apitypes.EventFileTransfer, apitypes.EventFileAccess,
		apitypes.EventUSBTransfer:
		if path == "" {
			return
		}
		if info, err := os.Stat(path); err != nil || info.IsDir() {
			return
		}
		stored, err := quarantine.Quarantine(path, quarantine.Record{
			RuleID:     details["rule_id"],
			MatchTypes: details["match_types"],
			User:       details["user"],
		})
		if err != nil {
			details["block_result"] = "failed"
			details["block_error"] = err.Error()
			log.Error().Err(err).Str("path", path).Msg("bloklama (karantina) başarısız")
			return
		}
		details["block_result"] = "quarantined"
		// quarantine_id'yi olay detayına ekle: sunucu paneli geri al/sil için bunu kullanır.
		details["quarantine_id"] = stored
		log.Warn().Str("path", path).Str("quarantine_id", stored).
			Msg("hassas dosya bloklandı ve karantinaya alındı")
	}
}
