package api

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/linuxdlp/server/internal/db/models"
	"gorm.io/gorm"
)

const (
	defaultMinPasswordLen = 12
	minPasswordLenFloor   = 8
)

// appSetting ayar değerini döndürür (yoksa boş).
func appSetting(db *gorm.DB, key string) string {
	var s models.AppSetting
	if err := db.Where("key = ?", key).First(&s).Error; err != nil {
		return ""
	}
	return s.Value
}

// minPasswordLen password_min_length ayarı; [8, 72] aralığına sıkıştırılır.
func minPasswordLen(db *gorm.DB) int {
	n, err := strconv.Atoi(strings.TrimSpace(appSetting(db, "password_min_length")))
	if err != nil {
		return defaultMinPasswordLen
	}
	return min(max(n, minPasswordLenFloor), maxPasswordLen)
}

// checkPasswordPolicy yeni/değişen parolayı denetler; hata metni ya da "" döner.
// En az minLen karakter, en çok 72 bayt (bcrypt sınırı), ≥3 karakter sınıfı ve kullanıcı adını içermeme.
func checkPasswordPolicy(pw, username string, minLen int) string {
	if len(pw) > maxPasswordLen {
		return fmt.Sprintf("şifre en fazla %d bayt olabilir", maxPasswordLen)
	}
	if utf8.RuneCountInString(pw) < minLen {
		return fmt.Sprintf("şifre en az %d karakter olmalı", minLen)
	}
	var lower, upper, digit, other bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			classes++
		}
	}
	if classes < 3 {
		return "şifre küçük harf, büyük harf, rakam ve sembolden en az üçünü içermeli"
	}
	// shortcut: 3 karakterden kısa kullanıcı adları yanlış pozitif üretir, kontrol edilmez.
	if u := strings.ToLower(username); len(u) >= 3 && strings.Contains(strings.ToLower(pw), u) {
		return "şifre kullanıcı adını içeremez"
	}
	return ""
}
