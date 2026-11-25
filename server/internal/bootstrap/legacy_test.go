package bootstrap

import (
	"testing"

	"github.com/linuxdlp/server/internal/db/models"
	"golang.org/x/crypto/bcrypt"
)

func TestLegacyDirectorySource(t *testing.T) {
	h := func(pw string, cost int) string {
		b, err := bcrypt.GenerateFromPassword([]byte(pw), cost)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	unusable, err := unusablePasswordHash()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, hash, want string
	}{
		{"eski LDAP", h("ldap-auth-only", bcrypt.MinCost), models.AuthSourceLDAP},
		{"eski Kerberos", h("kerberos-sso-only", bcrypt.MinCost), models.AuthSourceKerberos},
		{"gerçek yerel parola", h("Guclu-Parola-123", bcrypt.DefaultCost), ""},
		{"aynı parola yüksek maliyet (yerel kullanıcı seçmiş)", h("ldap-auth-only", bcrypt.DefaultCost), ""},
		{"göç sonrası kullanılamaz özet", unusable, ""},
		{"bozuk özet", "x", ""},
	}
	for _, c := range cases {
		if got := legacyDirectorySource(c.hash); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}
