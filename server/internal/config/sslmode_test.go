package config

import "testing"

func TestResolveSSLMode(t *testing.T) {
	cases := []struct {
		host, req, mode string
		warn            bool
	}{
		{"localhost", "", "disable", false},
		{"127.0.0.1", "", "disable", false},
		{"::1", "", "disable", false},
		{"/var/run/postgresql", "", "disable", false},
		{"db.example.com", "", "verify-full", false},
		{"10.0.0.5", "", "verify-full", false},
		{"db.example.com", "disable", "disable", true},
		{"localhost", "disable", "disable", false},
		{"db.example.com", "require", "require", false},
		{"db.example.com", "verify-ca", "verify-ca", false},
	}
	for _, c := range cases {
		m, w := ResolveSSLMode(c.host, c.req)
		if m != c.mode || (w != "") != c.warn {
			t.Errorf("%s/%q: mode=%s warn=%q", c.host, c.req, m, w)
		}
	}
}
