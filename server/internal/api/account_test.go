package api

import "testing"

func TestCheckPasswordPolicy(t *testing.T) {
	long := make([]byte, 73)
	for i := range long {
		long[i] = 'a'
	}
	for _, c := range []struct {
		name, pw, user string
		ok             bool
	}{
		{"geçerli 3 sınıf", "Abcdefgh1234", "ali", true},
		{"sembolle", "abcdefgh12!@", "ali", true},
		{"kısa", "Abc1234!x", "ali", false},
		{"2 sınıf", "abcdefgh12345", "ali", false},
		{"kullanıcı adı", "Zeynep-Kaya99x", "zeynep", false},
		{"kullanıcı adı büyük harf", "xxZEYNEPxx12a", "zeynep", false},
		{"72 bayt üstü", string(long) + "A1", "ali", false},
		{"72 bayt", "Aa1" + string(long[:69]), "ali", true},
		{"kısa kullanıcı adı yoksayılır", "Xxali-Xx123456", "al", true},
	} {
		if msg := checkPasswordPolicy(c.pw, c.user, 12); (msg == "") != c.ok {
			t.Errorf("%s: msg=%q ok=%v", c.name, msg, c.ok)
		}
	}
}

func TestRecoveryCodesSingleUse(t *testing.T) {
	plain, hashes := newRecoveryCodes()
	if len(plain) != 10 || len(hashes) != 10 {
		t.Fatal("10 kod beklenir")
	}
	rest, ok := consumeRecovery(hashes, plain[3])
	if !ok || len(rest) != 9 {
		t.Fatal("geçerli kod tüketilmeli")
	}
	if _, ok := consumeRecovery(rest, plain[3]); ok {
		t.Fatal("aynı kurtarma kodu ikinci kez kullanılamaz")
	}
	if _, ok := consumeRecovery(rest, "aaaaa-aaaaa"); ok {
		t.Fatal("yanlış kod kabul edilmemeli")
	}
}
