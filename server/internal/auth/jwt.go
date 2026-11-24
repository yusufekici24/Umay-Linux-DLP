package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	ActorID   string `json:"actor_id"`
	ActorType string `json:"actor_type"`
	Role      string `json:"role,omitempty"`
	// Typ token türü: access | refresh | agent. Middleware yalnızca access kabul eder.
	Typ string `json:"typ,omitempty"`
	// AuthTime oturumun ilk giriş anı (refresh'lerde değişmez; mutlak ömür buradan sayılır).
	AuthTime *jwt.NumericDate `json:"auth_time,omitempty"`
	// MFASetup: admin için MFA zorunlu ama kurulu değil; yalnızca kurulum uçları açık.
	MFASetup bool `json:"mfa_setup,omitempty"`
	jwt.RegisteredClaims
}

type JWTManager struct {
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	accessTTL  time.Duration
	refreshTTL time.Duration
	guard      *Guard
}

const (
	TypAccess  = "access"
	TypRefresh = "refresh"
	// TypMFAPending parola doğru, MFA kodu bekleniyor (Role alanı giriş yöntemini taşır).
	TypMFAPending = "mfa_pending"
)

func newJTI() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewJWTManager(privateKey *rsa.PrivateKey, publicKey *rsa.PublicKey) *JWTManager {
	return &JWTManager{
		privateKey: privateKey,
		publicKey:  publicKey,
		accessTTL:  15 * time.Minute,
		refreshTTL: 7 * 24 * time.Hour,
		guard:      NewGuard(nil, nil),
	}
}

func (m *JWTManager) GenerateAgentToken(agentID string) (string, error) {
	now := time.Now().UTC()
	claims := Claims{
		ActorID:   agentID,
		ActorType: "agent",
		Typ:       "agent",
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        newJTI(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(24 * time.Hour)),
			Issuer:    "linuxdlp-server",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(m.privateKey)
}

// MaxSessionLifetime oturumun ilk girişten itibaren mutlak ömrüdür; refresh ile uzatılamaz.
const MaxSessionLifetime = 12 * time.Hour

func (m *JWTManager) sign(c Claims, now, exp time.Time) (string, error) {
	c.ID = newJTI()
	c.IssuedAt = jwt.NewNumericDate(now)
	c.ExpiresAt = jwt.NewNumericDate(exp)
	c.Issuer = "linuxdlp-server"
	return jwt.NewWithClaims(jwt.SigningMethodRS256, c).SignedString(m.privateKey)
}

// IssueSession access+refresh çiftini üretir. authTime ilk (parola/MFA) giriş anıdır
// ve refresh'lerde değişmeden taşınır; her iki token da authTime+MaxSessionLifetime'ı
// aşamaz. idle refresh token ömrüdür = hareketsizlik zaman aşımı (refresh'ler arası boşluk).
func (m *JWTManager) IssueSession(actorID, role string, authTime time.Time, idle time.Duration, mfaSetup bool) (access, refresh string, accessExp time.Time, err error) {
	now := time.Now().UTC()
	hard := authTime.Add(MaxSessionLifetime)
	if !now.Before(hard) {
		return "", "", time.Time{}, ErrUnauthorized
	}
	accessExp = minTime(now.Add(m.accessTTL), hard)
	base := Claims{ActorID: actorID, ActorType: "admin", AuthTime: jwt.NewNumericDate(authTime)}
	ac := base
	ac.Role, ac.Typ, ac.MFASetup = role, TypAccess, mfaSetup
	if access, err = m.sign(ac, now, accessExp); err != nil {
		return
	}
	rc := base
	rc.Typ = TypRefresh
	refresh, err = m.sign(rc, now, minTime(now.Add(idle), hard))
	return
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// GenerateMFATicket parola doğrulandıktan sonra MFA adımı için 5 dk'lık tek kullanımlık bilet.
func (m *JWTManager) GenerateMFATicket(actorID, method string) (string, error) {
	now := time.Now().UTC()
	return m.sign(Claims{ActorID: actorID, ActorType: "admin", Typ: TypMFAPending, Role: method}, now, now.Add(5*time.Minute))
}

// VerifyMFATicket bileti doğrular (imza, tür, iptal); tüketmek çağıranın işidir (Guard.Revoke).
func (m *JWTManager) VerifyMFATicket(ctx context.Context, tokenStr string) (*Claims, error) {
	return m.verifyTyp(ctx, tokenStr, TypMFAPending)
}

func (m *JWTManager) PublicKeyPEM() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(m.publicKey)
	if err != nil {
		return "", err
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), nil
}

func (m *JWTManager) DecryptOAEP(ciphertext []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, m.privateKey, ciphertext, nil)
}

func (m *JWTManager) Verify(tokenStr string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("beklenmeyen imzalama yöntemi: %v", t.Header["alg"])
		}
		return m.publicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("token doğrulama hatası: %w", err)
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("geçersiz token")
	}
	return claims, nil
}

// Guard iptal listesi ve kullanıcı durumu önbelleğini döndürür.
func (m *JWTManager) Guard() *Guard { return m.guard }

// SetGuard Redis/DB destekli guard'ı bağlar (main'de bir kez çağrılır).
func (m *JWTManager) SetGuard(g *Guard) { m.guard = g }

var ErrUnauthorized = errors.New("yetkisiz")

// verifyTyp imzayı, token türünü ve jti iptalini doğrular.
func (m *JWTManager) verifyTyp(ctx context.Context, tokenStr, typ string) (*Claims, error) {
	claims, err := m.Verify(tokenStr)
	if err != nil {
		return nil, err
	}
	if claims.Typ != typ || claims.ID == "" || claims.ActorType != "admin" {
		return nil, ErrUnauthorized
	}
	if m.guard.IsRevoked(ctx, claims.ID) {
		return nil, ErrUnauthorized
	}
	return claims, nil
}

// checkUser kullanıcının var/aktif olduğunu, token'ın tokens_valid_after'dan sonra
// üretildiğini ve mutlak oturum ömrünün dolmadığını doğrular.
func (m *JWTManager) checkUser(claims *Claims) (UserState, error) {
	st, err := m.guard.User(claims.ActorID)
	if err != nil {
		return st, err
	}
	if !st.Active {
		return st, ErrUnauthorized
	}
	// iat saniye hassasiyetli: karşılaştırma da saniyeye kırpılır (aynı saniyedeki yeni oturum geçerli).
	if claims.IssuedAt == nil || claims.IssuedAt.Time.Before(st.TokensValidAfter.Truncate(time.Second)) {
		return st, ErrUnauthorized
	}
	if claims.AuthTime != nil && time.Now().After(claims.AuthTime.Add(MaxSessionLifetime)) {
		return st, ErrUnauthorized
	}
	return st, nil
}

// VerifyRefresh yalnızca iptal edilmemiş, geçerli oturuma ait refresh token kabul eder.
func (m *JWTManager) VerifyRefresh(ctx context.Context, tokenStr string) (*Claims, error) {
	claims, err := m.verifyTyp(ctx, tokenStr, TypRefresh)
	if err != nil {
		return nil, err
	}
	if _, err := m.checkUser(claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// Authenticate access token'ı doğrular; kullanıcının var/aktif olduğunu kontrol
// eder ve rolü token'dan değil kullanıcı kaydından (DB, kısa önbellekli) alır.
func (m *JWTManager) Authenticate(ctx context.Context, tokenStr string) (*Claims, error) {
	claims, err := m.verifyTyp(ctx, tokenStr, TypAccess)
	if err != nil {
		return nil, err
	}
	st, err := m.checkUser(claims)
	if err != nil {
		return nil, err
	}
	if st.Role != "" { // lookup yoksa token rolü kalır
		claims.Role = st.Role
	}
	return claims, nil
}
