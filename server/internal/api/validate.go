package api

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)

	usernameRe = regexp.MustCompile(`^[A-Za-z0-9._@\-]{1,128}$`)
)

func isValidUUID(s string) bool { return uuidRe.MatchString(s) }

func isValidEmail(s string) bool { return len(s) <= 254 && emailRe.MatchString(s) }

func isValidUsername(s string) bool { return usernameRe.MatchString(s) }

func validLen(s string, max int) bool { return len(s) <= max }

func inEnum(s string, allowed ...string) bool {
	for _, a := range allowed {
		if s == a {
			return true
		}
	}
	return false
}

func clampLimit(raw string, def, max int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func clampOffset(raw string) int {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0
	}
	// Derin offset'ler PostgreSQL'de tam tarama yapar; makul üst sınır.
	if n > 100_000 {
		return 100_000
	}
	return n
}

func sanitizeSearch(raw string, maxLen int) string {
	raw = strings.TrimSpace(raw)
	if len(raw) > maxLen {
		raw = raw[:maxLen]
	}

	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, raw)
}

func orderByWhitelist(field, fallback string, allowed map[string]string) string {
	if col, ok := allowed[field]; ok {
		return col
	}
	return fallback
}
