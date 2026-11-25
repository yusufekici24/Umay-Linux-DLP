package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var testScreens = map[string][]string{
	"analyst": {"dashboard", "events", "alerts", "agents", "groups", "reports", "system"},
	"viewer":  {"dashboard", "alerts"},
	"custom":  {"events", "policies"},
}

func screensFor(role string) []string { return testScreens[role] }

func TestAllowedMatrix(t *testing.T) {
	routes := []string{
		"GET /api/v1/audit",
		"GET /api/v1/events",
		"GET /api/v1/reports/events/export",
		"GET /api/v1/alerts",
		"POST /api/v1/alerts/{id}/acknowledge",
		"PATCH /api/v1/alerts/{id}/triage",
		"POST /api/v1/alerts/{id}/email",
		"POST /api/v1/alerts/{id}/comments",
		"GET /api/v1/policies",
		"POST /api/v1/policies",
		"PUT /api/v1/policies/{id}",
		"GET /api/v1/fingerprints",
		"POST /api/v1/fingerprints",
		"GET /api/v1/users",
		"GET /api/v1/settings",
		"GET /api/v1/performance",
		"GET /api/v1/search",
		"GET /api/v1/reports/dashboard",
		"GET /api/v1/me",
	}
	// sütunlar: admin, analyst, viewer, custom, bilinmeyen
	roles := []string{"admin", "analyst", "viewer", "custom", "ghost"}
	want := map[string]string{
		"GET /api/v1/audit":                    "YNNNN",
		"GET /api/v1/events":                   "YYNYN",
		"GET /api/v1/reports/events/export":    "YYNYN",
		"GET /api/v1/alerts":                   "YYYNN",
		"POST /api/v1/alerts/{id}/acknowledge": "YYNNN",
		"PATCH /api/v1/alerts/{id}/triage":     "YYNNN",
		"POST /api/v1/alerts/{id}/email":       "YYNNN",
		"POST /api/v1/alerts/{id}/comments":    "YYNNN",
		"GET /api/v1/policies":                 "YYNYN",
		"POST /api/v1/policies":                "YNNNN",
		"PUT /api/v1/policies/{id}":            "YNNNN",
		"GET /api/v1/fingerprints":             "YNNNN",
		"POST /api/v1/fingerprints":            "YNNNN",
		"GET /api/v1/users":                    "YNNNN",
		"GET /api/v1/settings":                 "YNNNN",
		"GET /api/v1/performance":              "YNNNN",
		"GET /api/v1/search":                   "YNNNN",
		"GET /api/v1/reports/dashboard":        "YYYNN",
		"GET /api/v1/me":                       "YYYYY",
	}
	for _, rt := range routes {
		rule, ok := Rules[rt]
		if !ok {
			t.Fatalf("kural yok: %s", rt)
		}
		for i, role := range roles {
			got := Allowed(rule, role, screensFor)
			if exp := want[rt][i] == 'Y'; got != exp {
				t.Errorf("%s rol=%s: got %v want %v", rt, role, got, exp)
			}
		}
	}
}

// Her mutasyon rotası Operate/AdminOnly/Personal olmalı; Read olamaz.
func TestMutationsNeverReadLevel(t *testing.T) {
	for k, r := range Rules {
		// stream-ticket POST ama veri değiştirmez (kısa ömürlü bilet üretir; EventSource GET'e bilet gerekir).
		if !strings.HasPrefix(k, "GET ") && r.Level == Read && k != "POST /api/v1/events/stream-ticket" {
			t.Errorf("mutasyon rotası Read seviyesinde: %s", k)
		}
		if (r.Level == Read || r.Level == Operate) && len(r.Screens) == 0 {
			t.Errorf("ekransız Read/Operate kuralı: %s", k)
		}
	}
}

func TestRequirePermissionFailClosedAndJSON(t *testing.T) {
	mux := http.NewServeMux()
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	setRole := func(role string, next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(contextWithClaims(r, role))
			next.ServeHTTP(w, r)
		})
	}
	mux.Handle("GET /api/v1/unmapped", setRole("admin", RequirePermission(screensFor)(ok)))
	mux.Handle("GET /api/v1/audit", setRole("viewer", RequirePermission(screensFor)(ok)))
	mux.Handle("GET /api/v1/me", setRole("viewer", RequirePermission(screensFor)(ok)))

	for path, code := range map[string]int{"/api/v1/unmapped": 403, "/api/v1/audit": 403, "/api/v1/me": 200} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != code {
			t.Errorf("%s: %d, beklenen %d", path, w.Code, code)
		}
		if code == 403 && !strings.Contains(w.Body.String(), `"code":403`) {
			t.Errorf("%s: 403 gövdesi JSON değil: %s", path, w.Body.String())
		}
	}
}

func contextWithClaims(r *http.Request, role string) context.Context {
	return context.WithValue(r.Context(), ClaimsKey, &Claims{ActorID: "u", ActorType: "admin", Role: role})
}
