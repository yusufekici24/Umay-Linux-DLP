package auth

import (
	"net/http"
	"slices"
)

// Level bir ucun gerektirdigi yetki seviyesidir.
type Level int

const (
	// Read: rolün ekranlarından en az biri (Rule.Screens) gerekir.
	Read Level = iota + 1
	// Operate: ekran + yazma yetkili rol (OperatorRoles) gerekir.
	Operate
	// AdminOnly: yalnızca admin.
	AdminOnly
	// Personal: giriş yapmış herhangi bir kullanıcı (kendi profili vb.).
	Personal
)

// Rule: ekranlar "herhangi biri" (any-of) semantiğindedir.
type Rule struct {
	Level   Level
	Screens []string
}

// OperatorRoles yerleşik rollerden mutasyon (alarm triyajı vb.) yapabilenler.
// viewer ve özel roller salt-okunurdur.
var OperatorRoles = []string{"admin", "analyst"}

// RoleOf rolün tek okuma noktasıdır; rol kaynağı DB'ye taşınınca yalnızca burası değişir.
func RoleOf(r *http.Request) string {
	if c := GetClaims(r.Context()); c != nil {
		return c.Role
	}
	return ""
}

func s(screens ...string) []string { return screens }

// Rules JWT isteyen her rota için "METHOD pattern" → gereken izin. Burada
// olmayan rota reddedilir (fail-closed). Admin-only ekranlar: search, users,
// settings, performance, audit.
var Rules = map[string]Rule{
	"GET /api/v1/auth/kerberos/status":  {Level: AdminOnly},
	"POST /api/v1/auth/kerberos/keytab": {Level: AdminOnly},

	"GET /api/v1/health/detailed": {Read, s("system")},
	"GET /api/v1/performance":     {Level: AdminOnly},
	"GET /api/v1/license":         {Level: AdminOnly},
	"POST /api/v1/license":        {Level: AdminOnly},

	"GET /api/v1/agents":                          {Read, s("agents", "groups", "policies", "reports", "rollouts")},
	"GET /api/v1/agents/revoked":                  {Read, s("agents")},
	"GET /api/v1/agents/{id}":                     {Read, s("agents")},
	"GET /api/v1/agents/{id}/health":              {Read, s("agents", "system")},
	"GET /api/v1/crl.pem":                         {Read, s("agents")},
	"DELETE /api/v1/agents/{id}":                  {Level: AdminOnly},
	"PATCH /api/v1/agents/{id}/group":             {Level: AdminOnly},
	"POST /api/v1/agents/{id}/approve":            {Level: AdminOnly},
	"POST /api/v1/agents/{id}/revoke":             {Level: AdminOnly},
	"POST /api/v1/agents/{id}/unrevoke":           {Level: AdminOnly},
	"POST /api/v1/agents/{id}/restart":            {Level: AdminOnly},
	"POST /api/v1/agents/{id}/reload":             {Level: AdminOnly},
	"POST /api/v1/agents/{id}/shutdown":           {Level: AdminOnly},
	"POST /api/v1/agents/{id}/update":             {Level: AdminOnly},
	"POST /api/v1/agents/{id}/report-health":      {Level: AdminOnly},
	"GET /api/v1/agents/{id}/quarantine":          {Level: AdminOnly},
	"POST /api/v1/agents/{id}/quarantine/restore": {Level: AdminOnly},
	"POST /api/v1/agents/{id}/quarantine/delete":  {Level: AdminOnly},
	"POST /api/v1/agents/restart-all":             {Level: AdminOnly},

	"GET /api/v1/groups":               {Read, s("groups", "agents", "policies", "rollouts")},
	"POST /api/v1/groups":              {Level: AdminOnly},
	"PUT /api/v1/groups/{id}":          {Level: AdminOnly},
	"DELETE /api/v1/groups/{id}":       {Level: AdminOnly},
	"POST /api/v1/groups/{id}/agents":  {Level: AdminOnly},
	"POST /api/v1/groups/{id}/restart": {Level: AdminOnly},
	"POST /api/v1/groups/{id}/update":  {Level: AdminOnly},

	"GET /api/v1/rollouts":               {Read, s("rollouts")},
	"POST /api/v1/rollouts":              {Level: AdminOnly},
	"POST /api/v1/rollouts/{id}/promote": {Level: AdminOnly},
	"POST /api/v1/rollouts/{id}/abort":   {Level: AdminOnly},

	"GET /api/v1/events":                            {Read, s("events")},
	"POST /api/v1/events/stream-ticket":             {Read, s("events", "dashboard")},
	"GET /api/v1/events/dead-letter":                {Read, s("events", "system")},
	"POST /api/v1/events/dead-letter/requeue":       {Level: AdminOnly},
	"POST /api/v1/events/index-dead-letter/requeue": {Level: AdminOnly},

	"GET /api/v1/fingerprints":         {Read, s("fingerprints")},
	"POST /api/v1/fingerprints":        {Level: AdminOnly},
	"DELETE /api/v1/fingerprints/{id}": {Level: AdminOnly},

	"GET /api/v1/policies":         {Read, s("policies", "groups")},
	"POST /api/v1/policies":        {Level: AdminOnly},
	"PUT /api/v1/policies/{id}":    {Level: AdminOnly},
	"DELETE /api/v1/policies/{id}": {Level: AdminOnly},

	"GET /api/v1/alerts":                   {Read, s("alerts")},
	"GET /api/v1/alerts/{id}/comments":     {Read, s("alerts")},
	"POST /api/v1/alerts/{id}/acknowledge": {Operate, s("alerts")},
	"PATCH /api/v1/alerts/{id}/triage":     {Operate, s("alerts")},
	"POST /api/v1/alerts/{id}/comments":    {Operate, s("alerts")},
	"POST /api/v1/alerts/{id}/email":       {Operate, s("alerts")},
	"POST /api/v1/notify/test-email":       {Level: AdminOnly},
	"POST /api/v1/notify/test-webhook":     {Level: AdminOnly},

	"GET /api/v1/users":         {Level: AdminOnly},
	"POST /api/v1/users":        {Level: AdminOnly},
	"PATCH /api/v1/users/{id}":  {Level: AdminOnly},
	"DELETE /api/v1/users/{id}": {Level: AdminOnly},

	"GET /api/v1/settings":       {Level: AdminOnly},
	"PATCH /api/v1/settings":     {Level: AdminOnly},
	"GET /api/v1/settings/{key}": {Level: AdminOnly},

	"POST /api/v1/ldap/test":   {Level: AdminOnly},
	"GET /api/v1/ldap/users":   {Level: AdminOnly},
	"POST /api/v1/ldap/import": {Level: AdminOnly},
	"POST /api/v1/ldap/sync":   {Level: AdminOnly},

	"GET /api/v1/reports/dashboard":       {Read, s("dashboard", "reports")},
	"GET /api/v1/reports/sensitive-types": {Read, s("dashboard", "reports")},
	"GET /api/v1/reports/events/summary":  {Read, s("reports")},
	"GET /api/v1/reports/users/activity":  {Read, s("reports")},
	"GET /api/v1/reports/compliance":      {Level: AdminOnly},
	"GET /api/v1/reports/events/export":   {Read, s("events", "reports")},
	"GET /api/v1/reports/alerts/export":   {Read, s("alerts", "reports")},
	"GET /api/v1/reports/by-rule":         {Read, s("reports")},
	"GET /api/v1/reports/by-group":        {Read, s("reports")},
	"GET /api/v1/reports/user-risk":       {Read, s("reports")},
	"GET /api/v1/reports/agent-detail":    {Read, s("reports")},
	"GET /api/v1/reports/rule-detail":     {Read, s("reports")},

	"GET /api/v1/audit":        {Level: AdminOnly},
	"GET /api/v1/audit/verify": {Level: AdminOnly},

	"GET /api/v1/me":                    {Level: Personal},
	"POST /api/v1/me/password":          {Level: Personal},
	"POST /api/v1/me/mfa/setup":         {Level: Personal},
	"POST /api/v1/me/mfa/enable":        {Level: Personal},
	"POST /api/v1/me/mfa/disable":       {Level: Personal},
	"POST /api/v1/users/{id}/mfa/reset": {Level: AdminOnly},
	"POST /api/v1/auth/logout":          {Level: Personal},
	"GET /api/v1/rbac/roles":            {Level: AdminOnly},
	"POST /api/v1/rbac/roles":           {Level: AdminOnly},
	"PUT /api/v1/rbac/roles/{name}":     {Level: AdminOnly},
	"DELETE /api/v1/rbac/roles/{name}":  {Level: AdminOnly},

	"POST /api/v1/enrollment/tokens":        {Level: AdminOnly},
	"GET /api/v1/enrollment/tokens":         {Level: AdminOnly},
	"DELETE /api/v1/enrollment/tokens/{id}": {Level: AdminOnly},

	"GET /api/v1/agent/download":          {Level: AdminOnly},
	"GET /api/v1/agent/package/info":      {Level: AdminOnly},
	"POST /api/v1/agent/token/regenerate": {Level: AdminOnly},

	"GET /api/v1/search": {Level: AdminOnly},
}

// Allowed izin kararını verir. screensFor rolün ekranlarını döndürür (admin için çağrılmaz).
func Allowed(rule Rule, role string, screensFor func(string) []string) bool {
	if role == "admin" {
		return true
	}
	switch rule.Level {
	case Personal:
		return role != ""
	case Read, Operate:
		if rule.Level == Operate && !slices.Contains(OperatorRoles, role) {
			return false
		}
		return slices.ContainsFunc(screensFor(role), func(sc string) bool { return slices.Contains(rule.Screens, sc) })
	}
	return false // AdminOnly ve bilinmeyen seviye
}

// mfaSetupAllowed MFA kurulumu zorunlu (claims.MFASetup) oturumda açık tek uçlar.
var mfaSetupAllowed = map[string]bool{
	"GET /api/v1/me": true, "POST /api/v1/me/mfa/setup": true,
	"POST /api/v1/me/mfa/enable": true, "POST /api/v1/auth/logout": true,
}

// RequirePermission JWT middleware'inden SONRA çalışır; r.Pattern için Rules'ta
// kayıt yoksa 403 döner (fail-closed).
func RequirePermission(screensFor func(role string) []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c := GetClaims(r.Context()); c != nil && c.MFASetup && !mfaSetupAllowed[r.Pattern] {
				http.Error(w, `{"code":403,"message":"MFA kurulumu gerekli"}`, http.StatusForbidden)
				return
			}
			rule, ok := Rules[r.Pattern]
			if !ok || !Allowed(rule, RoleOf(r), screensFor) {
				http.Error(w, `{"code":403,"message":"yetersiz yetki"}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
