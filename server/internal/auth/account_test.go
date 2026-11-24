package auth

import (
	"context"
	"testing"
	"time"
)

func TestTOTPRFC6238Vectors(t *testing.T) {
	sec := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		got, err := totpAt(sec, ts/30, 8)
		if err != nil || got != want {
			t.Errorf("t=%d: %s (%v), beklenen %s", ts, got, err, want)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	sec := NewTOTPSecret()
	now := time.Unix(1700000000, 0)
	cur := now.Unix() / 30
	code := func(step int64) string { c, _ := totpAt(sec, step, 6); return c }

	for d, ok := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		if _, got := VerifyTOTP(sec, code(cur+d), now, 0); got != ok {
			t.Errorf("pencere %+d: %v, beklenen %v", d, got, ok)
		}
	}
	step, ok := VerifyTOTP(sec, code(cur), now, 0)
	if !ok || step != cur {
		t.Fatal("geçerli kod kabul edilmeli")
	}
	if _, ok := VerifyTOTP(sec, code(cur), now, step); ok {
		t.Fatal("aynı kod ikinci kez kabul edilmemeli")
	}
	if _, ok := VerifyTOTP(sec, code(cur-1), now, step); ok {
		t.Fatal("daha eski adım kabul edilmemeli")
	}
	if _, ok := VerifyTOTP(sec, "12345", now, 0); ok {
		t.Fatal("kısa kod reddedilmeli")
	}
}

func TestUserLimiterLocksAfterTen(t *testing.T) {
	l := NewUserLimiter(nil)
	ctx := context.Background()
	for i := 0; i < UserLockThreshold-1; i++ {
		l.Fail(ctx, "Ali")
	}
	if l.Locked(ctx, "ali") {
		t.Fatal("9 denemede kilit olmamalı")
	}
	l.Fail(ctx, "ALI")
	if !l.Locked(ctx, "ali") {
		t.Fatal("10. denemede kilitlenmeli (büyük/küçük harf duyarsız)")
	}
	if l.Locked(ctx, "veli") {
		t.Fatal("başka kullanıcı etkilenmemeli")
	}
	l.Clear(ctx, "ali")
	if l.Locked(ctx, "ali") {
		t.Fatal("Clear sonrası kilit açılmalı")
	}
}

func TestTokensValidAfterAndAbsoluteLifetime(t *testing.T) {
	users := map[string]UserState{"u1": {Role: "analyst", Active: true}}
	m := newTestMgr(t, users, nil)
	mw := RequireJWT(m)
	ctx := context.Background()

	access, refresh, _, err := m.IssueSession("u1", "analyst", time.Now(), time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if c := call(t, mw, "/x", access); c != 200 {
		t.Fatalf("200 beklenir, %d", c)
	}
	users["u1"] = UserState{Role: "analyst", Active: true, TokensValidAfter: time.Now().Add(2 * time.Second)}
	m.Guard().Invalidate("u1")
	if c := call(t, mw, "/x", access); c != 401 {
		t.Fatalf("tokens_valid_after sonrası eski access 401 olmalı, %d", c)
	}
	if _, err := m.VerifyRefresh(ctx, refresh); err == nil {
		t.Fatal("eski refresh reddedilmeli")
	}

	// mutlak ömür: auth_time + MaxSessionLifetime sonrası yeni oturum/refresh çıkmaz
	if _, _, _, err := m.IssueSession("u1", "analyst", time.Now().Add(-MaxSessionLifetime-time.Minute), time.Hour, false); err == nil {
		t.Fatal("mutlak ömür dolmuş oturum yenilenememeli")
	}
	// refresh ömrü mutlak sınırı aşamaz (kalan 10 dk, hareketsizlik 1 saat)
	at := time.Now().Add(-MaxSessionLifetime + 10*time.Minute)
	_, ref2, accExp, err := m.IssueSession("u1", "analyst", at, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := m.Verify(ref2)
	if limit := at.Add(MaxSessionLifetime).Add(time.Second); rc.ExpiresAt.After(limit) || accExp.After(limit) {
		t.Fatalf("token ömrü mutlak sınırı aştı: refresh=%v access=%v", rc.ExpiresAt, accExp)
	}
	if rc.AuthTime == nil || rc.AuthTime.Unix() != at.Unix() {
		t.Fatal("auth_time refresh'e taşınmalı")
	}
}

func TestMFATicketIsNotAccessToken(t *testing.T) {
	m := newTestMgr(t, map[string]UserState{"u1": {Role: "admin", Active: true}}, nil)
	tk, _ := m.GenerateMFATicket("u1", "local")
	if c := call(t, RequireJWT(m), "/x", tk); c != 401 {
		t.Fatalf("mfa bileti korumalı uçta 401 olmalı, %d", c)
	}
	if _, err := m.VerifyMFATicket(context.Background(), tk); err != nil {
		t.Fatal(err)
	}
}
