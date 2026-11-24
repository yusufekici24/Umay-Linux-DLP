package api

import (
	"testing"

	"github.com/linuxdlp/server/internal/db/models"
	"golang.org/x/crypto/bcrypt"
)

func TestCheckLogin(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("dogru-parola"), bcrypt.MinCost)
	local := func(active bool) *models.AdminUser {
		return &models.AdminUser{PasswordHash: string(hash), Active: active, AuthSource: "local"}
	}
	ldap := func(active bool) *models.AdminUser {
		return &models.AdminUser{PasswordHash: string(hash), Active: active, AuthSource: models.AuthSourceLDAP}
	}
	cases := []struct {
		name       string
		user       *models.AdminUser
		pass       string
		ldapOK     bool
		want       bool
		wantCalled bool
	}{
		{"yerel doğru parola", local(true), "dogru-parola", false, true, false},
		{"yerel yanlış parola LDAP'a düşmez (LDAP kabul etse bile)", local(true), "yanlis", true, false, false},
		{"yerel pasif hesap", local(false), "dogru-parola", true, false, false},
		{"LDAP kaynaklı hesap LDAP ile", ldap(true), "x", true, true, true},
		{"LDAP kaynaklı hesap yerel parolayla girmez", ldap(true), "dogru-parola", false, false, true},
		{"LDAP pasif hesap yeniden aktifleşmez", ldap(false), "x", true, false, false},
		{"hesap yok: LDAP ile oluşturma", nil, "x", true, true, true},
		{"hesap yok: LDAP reddederse red", nil, "x", false, false, true},
	}
	for _, c := range cases {
		called := false
		got := checkLogin(c.user, c.pass, func() bool { called = true; return c.ldapOK })
		if got != c.want || called != c.wantCalled {
			t.Errorf("%s: got=%v called=%v, want=%v called=%v", c.name, got, called, c.want, c.wantCalled)
		}
	}
}
