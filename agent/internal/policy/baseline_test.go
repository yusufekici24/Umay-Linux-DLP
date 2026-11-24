package policy

import (
	"testing"

	"github.com/linuxdlp/agent/pkg/apitypes"
)

func TestEnforceBaseline(t *testing.T) {
	r := func(id string) apitypes.PolicyRule { return apitypes.PolicyRule{ID: id, Pattern: "x"} }
	base := []apitypes.PolicyRule{r("b1"), r("b2")}
	cases := []struct {
		name     string
		rules    []apitypes.PolicyRule
		min      int
		baseline []apitypes.PolicyRule
		wantLen  int
		enforced bool
		wantErr  bool
	}{
		{"yapılandırılmamış: değişmez", nil, 0, nil, 0, false, false},
		{"boş politika, taban var → taban korunur", nil, 0, base, 2, true, false},
		{"yeterli kural: değişmez", []apitypes.PolicyRule{r("a")}, 1, base, 1, false, false},
		{"eksik kural, taban tamamlar", []apitypes.PolicyRule{r("a")}, 3, base, 3, true, false},
		{"çakışan id tekrarlanmaz", []apitypes.PolicyRule{r("b1")}, 2, base, 2, true, false},
		{"min_rules var ama taban yok → hata", nil, 1, nil, 0, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, enforced, err := EnforceBaseline(apitypes.Policy{Rules: tc.rules}, tc.min, tc.baseline)
			if (err != nil) != tc.wantErr || enforced != tc.enforced || len(got.Rules) != tc.wantLen {
				t.Fatalf("len=%d enforced=%v err=%v", len(got.Rules), enforced, err)
			}
		})
	}
}
