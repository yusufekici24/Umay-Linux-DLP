package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 varsayılanı; kimlik doğrulayıcı uygulamaları SHA1 bekler
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpStep   = 30
	totpDigits = 6
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret 160 bitlik rastgele sır (base32, dolgusuz).
func NewTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return b32.EncodeToString(b)
}

// TOTPURI kimlik doğrulayıcı uygulamaların içe aktardığı otpauth:// adresi.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		label, secret, url.QueryEscape(issuer))
}

// totpAt RFC 6238 (HMAC-SHA1) kodunu, verilen zaman adımı sayacı için üretir.
func totpAt(secret string, counter int64, digits int) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod), nil
}

// VerifyTOTP kodu now'daki adım ±1 penceresinde doğrular. lastStep ve altındaki
// adımlar reddedilir (aynı kod iki kez kullanılamaz); eşleşen adım döner, çağıran saklar.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	cur := now.Unix() / totpStep
	matched := int64(0)
	for d := int64(-1); d <= 1; d++ { // sabit sürede tüm pencere denenir
		want, err := totpAt(secret, cur+d, totpDigits)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && cur+d > lastStep {
			matched = cur + d
		}
	}
	return matched, matched != 0
}
