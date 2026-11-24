package version

import "testing"

func TestNewer(t *testing.T) {
	for _, tc := range []struct {
		cand, cur string
		want      bool
	}{
		{"1.2.1", "1.2.0", true}, {"1.3.0", "1.2.9", true}, {"2.0.0", "1.9.9", true},
		{"1.2.0", "1.2.0", false}, {"1.1.9", "1.2.0", false}, {"0.9.0", "1.0.0", false},
		{"garbage", "1.0.0", false},
	} {
		if got := Newer(tc.cand, tc.cur); got != tc.want {
			t.Errorf("Newer(%q,%q)=%v", tc.cand, tc.cur, got)
		}
	}
}
