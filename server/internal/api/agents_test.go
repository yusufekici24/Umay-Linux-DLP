package api

import (
	"testing"

	"github.com/linuxdlp/server/internal/db/models"
)

func TestDecideRegistration(t *testing.T) {
	ag := func(st string) *models.Agent { return &models.Agent{Status: st} }
	list := func(sts ...string) []models.Agent {
		var out []models.Agent
		for _, s := range sts {
			out = append(out, models.Agent{Status: s})
		}
		return out
	}
	cases := []struct {
		name   string
		cert   *models.Agent
		others []models.Agent
		want   regDecision
	}{
		{"yeni makine", nil, nil, regAllow},
		{"aynı sertifika, normal yeniden başlatma", ag("active"), nil, regAllow},
		{"aynı sertifika, pasif ajan", ag("inactive"), nil, regAllow},
		{"enrolled yer tutucu ilk kayıt", ag("enrolled"), nil, regAllow},
		{"iptal edilmiş sertifika", ag("revoked"), nil, regReject},
		{"iptal edilmiş makine yeni sertifikayla (kayıtsız)", nil, list("revoked"), regReject},
		{"iptal edilmiş makine yeni sertifikayla (enrolled)", ag("enrolled"), list("revoked"), regReject},
		{"aktif ajanın hardware_id'si farklı sertifikayla", ag("enrolled"), list("active"), regPending},
		{"aktif ajanın hardware_id'si, kayıtsız sertifika", nil, list("inactive"), regPending},
		{"bekleyen ajan onaylanana dek bekler", ag(AgentStatusPending), nil, regPending},
		{"revoked ve active birlikte: ret kazanır", nil, list("active", "revoked"), regReject},
	}
	for _, c := range cases {
		if got := decideRegistration(c.cert, c.others); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}

func TestAgentMayCall(t *testing.T) {
	for st, want := range map[string]bool{
		"active": true, "inactive": true, "blocked": true,
		"revoked": false, AgentStatusPending: false, AgentStatusEnrolled: false,
	} {
		if AgentMayCall(st) != want {
			t.Errorf("AgentMayCall(%q) != %v", st, want)
		}
	}
}
