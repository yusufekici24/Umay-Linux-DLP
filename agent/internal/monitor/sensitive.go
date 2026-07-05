package monitor

import (
	"regexp"
	"strings"
	"sync/atomic"
)

var maskingEnabled atomic.Bool

func init() {
	maskingEnabled.Store(true)
}

func SetMasking(enabled bool) {
	maskingEnabled.Store(enabled)
}

func MaskingEnabled() bool {
	return maskingEnabled.Load()
}

type SensitiveMatch struct {
	Type    string
	Value   string
	Pattern string
}

type sensitivePattern struct {
	name     string
	re       *regexp.Regexp
	validate func(s string) bool
}

var patterns = []sensitivePattern{
	{
		name: "tckn",

		re:       regexp.MustCompile(`\b([1-9][0-9]{10})\b`),
		validate: validateTCKN,
	},
	{
		name: "vkn",

		re:       regexp.MustCompile(`\b([0-9]{10})\b`),
		validate: validateVKN,
	},
	{
		name: "credit_card",

		re:       regexp.MustCompile(`\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b`),
		validate: luhnCheck,
	},
	{
		name: "iban_tr",

		re:       regexp.MustCompile(`\bTR[\s\-]?[0-9]{2}(?:[\s\-]?[0-9]{4}){5}[\s\-]?[0-9]{2}\b`),
		validate: validateIBANTR,
	},
	{
		name: "email",
		re:   regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
	},
	{
		name: "passport_tr",

		re: regexp.MustCompile(`\b[A-Z]{1,2}[0-9]{6,7}\b`),
	},
	{
		name: "ipv4_private",

		re: regexp.MustCompile(`\b(?:10|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}\b`),
	},
}

func ScanText(text string) []SensitiveMatch {
	if text == "" {
		return nil
	}

	normalized := strings.Join(strings.Fields(text), " ")

	var matches []SensitiveMatch
	seen := make(map[string]bool)

	for _, p := range patterns {
		found := p.re.FindAllString(normalized, -1)
		for _, val := range found {

			if p.validate != nil && !p.validate(val) {
				continue
			}
			key := p.name + ":" + val
			if seen[key] {
				continue
			}
			seen[key] = true

			logged := val
			if maskingEnabled.Load() {
				logged = maskValue(p.name, val)
			}
			matches = append(matches, SensitiveMatch{
				Type:    p.name,
				Value:   logged,
				Pattern: p.name,
			})
		}
	}
	return matches
}

func maskValue(dataType, val string) string {
	switch dataType {
	case "tckn", "vkn":
		if len(val) > 4 {
			return val[:3] + strings.Repeat("*", len(val)-6) + val[len(val)-3:]
		}
	case "credit_card":
		if len(val) >= 12 {
			return val[:4] + " **** **** " + val[len(val)-4:]
		}
	case "iban_tr":
		if len(val) > 8 {
			return val[:4] + strings.Repeat("*", len(val)-8) + val[len(val)-4:]
		}
	case "email":
		parts := strings.SplitN(val, "@", 2)
		if len(parts) == 2 && len(parts[0]) > 2 {
			return parts[0][:2] + "***@" + parts[1]
		}
	}
	if len(val) > 4 {
		return val[:2] + strings.Repeat("*", len(val)-4) + val[len(val)-2:]
	}
	return "****"
}

func validateTCKN(s string) bool {
	if len(s) != 11 {
		return false
	}
	digits := make([]int, 11)
	for i, c := range s {
		if c < '0' || c > '9' {
			return false
		}
		digits[i] = int(c - '0')
	}
	if digits[0] == 0 {
		return false
	}

	oddSum := digits[0] + digits[2] + digits[4] + digits[6] + digits[8]
	evenSum := digits[1] + digits[3] + digits[5] + digits[7]
	if (oddSum*7-evenSum)%10 != digits[9] {
		return false
	}

	sum := 0
	for i := 0; i < 10; i++ {
		sum += digits[i]
	}
	return sum%10 == digits[10]
}

func validateVKN(s string) bool {
	if len(s) != 10 {
		return false
	}
	digits := make([]int, 10)
	for i, c := range s {
		if c < '0' || c > '9' {
			return false
		}
		digits[i] = int(c - '0')
	}

	var sum int
	for i := 0; i < 9; i++ {
		v := (digits[i] + 10 - i) % 10
		if v != 9 {
			v = (v * (1 << (9 - i))) % 9
		}
		sum += v
	}
	return (10-sum%10)%10 == digits[9]
}

func validateIBANTR(s string) bool {
	// Boşluk/tire dışındaki karakterleri say — regexp derlemeden (sıcak yol).
	n := 0
	for _, c := range s {
		if c != ' ' && c != '\t' && c != '-' {
			n++
		}
	}
	return n == 26
}

func luhnCheck(s string) bool {
	// Rakamları yerinde topla — her çağrıda regexp derlemek yerine (bu fonksiyon
	// taranan her dosyadaki her kart-benzeri eşleşme için çalışır).
	digits := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits = append(digits, s[i])
		}
	}
	clean := string(digits)
	if len(clean) < 13 || len(clean) > 19 {
		return false
	}

	var sum int
	nDigits := len(clean)
	parity := nDigits % 2

	for i := 0; i < nDigits; i++ {
		digit := int(clean[i] - '0')
		if i%2 == parity {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
	}
	return sum%10 == 0
}
