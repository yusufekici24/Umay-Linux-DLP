package policy

import (
	"errors"

	"github.com/linuxdlp/agent/pkg/apitypes"
)

// EnforceBaseline imzalı bile olsa zayıf/boş bir politikaya karşı yerel tabanı
// korur (O12). minRules<=0 ve taban boşsa hiçbir şey yapmaz (varsayılan
// davranış değişmez). Politika minRules'tan az kural içeriyorsa tabandaki
// (politikada olmayan) kurallar eklenir ve enforced=true döner. Taban
// gereksinimi karşılayamıyorsa (taban yok/yetersiz) hata döner; çağıran
// politikayı reddedip mevcut politikayı korur.
func EnforceBaseline(p apitypes.Policy, minRules int, baseline []apitypes.PolicyRule) (apitypes.Policy, bool, error) {
	if minRules <= 0 && len(baseline) > 0 {
		minRules = 1
	}
	if minRules <= 0 || len(p.Rules) >= minRules {
		return p, false, nil
	}
	have := make(map[string]bool, len(p.Rules))
	for _, r := range p.Rules {
		have[r.ID] = true
	}
	merged := append([]apitypes.PolicyRule(nil), p.Rules...)
	for _, r := range baseline {
		if !have[r.ID] {
			merged = append(merged, r)
		}
	}
	if len(merged) < minRules {
		return p, false, errors.New("politika min_rules altında ve yerel taban yetersiz")
	}
	p.Rules = merged
	return p, true, nil
}
