package main

import (
	"os"
	"regexp"
	"testing"

	"github.com/linuxdlp/server/internal/auth"
)

// main.go'da jwtMiddleware/RequireJWTQuery ile sarılan her rota auth.Rules'ta olmalı.
func TestEveryJWTRouteHasRule(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`adminMux\.Handle\("([A-Z]+ [^"]+)",\s*(jwtMiddleware|auth\.RequireJWTQuery)`)
	m := re.FindAllStringSubmatch(string(src), -1)
	if len(m) < 50 {
		t.Fatalf("beklenenden az JWT rotası bulundu: %d", len(m))
	}
	seen := map[string]bool{}
	for _, x := range m {
		seen[x[1]] = true
		if _, ok := auth.Rules[x[1]]; !ok {
			t.Errorf("rota için izin kuralı yok (fail-closed reddedilir): %s", x[1])
		}
	}
	for k := range auth.Rules {
		if !seen[k] {
			t.Errorf("kural main.go'da bir rotaya karşılık gelmiyor: %s", k)
		}
	}
}
