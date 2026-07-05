package worker

import "testing"

func TestClampRetentionDays(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"365", 365},
		{"30", 30},
		{"7", 7},
		{"3", retentionMinDays},   // alt sınırın altı → min
		{"0", retentionDefaultDays},
		{"-5", retentionDefaultDays},
		{"", retentionDefaultDays},
		{"abc", retentionDefaultDays},
		{"1000", 1000},
	}
	for _, c := range cases {
		if got := clampRetentionDays(c.raw); got != c.want {
			t.Errorf("clampRetentionDays(%q) = %d, beklenen %d", c.raw, got, c.want)
		}
	}
}
