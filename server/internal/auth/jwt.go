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

func (m *JWTManager) GenerateAccessToken(actorID, actorType, role string) (string, error) {
	now := time.Now().UTC()
	claims := Claims{
		ActorID:   actorID,
		ActorType: actorType,
		Role:      role,
		Typ:       TypAccess,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        newJTI(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(m.accessTTL)),
			Issuer:    "linuxdlp-server",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(m.privateKey)
}

func (m *JWTManager) GenerateRefreshToken(actorID, actorType string) (string, error) {
	now := time.Now().UTC()
	claims := Claims{
		ActorID:   actorID,
		ActorType: actorType,
		Typ:       TypRefresh,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        newJTI(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(m.refreshTTL)),
			Issuer:    "linuxdlp-server",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(m.privateKey)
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

// VerifyRefresh yalnızca iptal edilmemiş refresh token kabul eder.
func (m *JWTManager) VerifyRefresh(ctx context.Context, tokenStr string) (*Claims, error) {
	return m.verifyTyp(ctx, tokenStr, TypRefresh)
}

// Authenticate access token'ı doğrular; kullanıcının var/aktif olduğunu kontrol
// eder ve rolü token'dan değil kullanıcı kaydından (DB, kısa önbellekli) alır.
func (m *JWTManager) Authenticate(ctx context.Context, tokenStr string) (*Claims, error) {
	claims, err := m.verifyTyp(ctx, tokenStr, TypAccess)
	if err != nil {
		return nil, err
	}
	st, err := m.guard.User(claims.ActorID)
	if err != nil {
		return nil, err
	}
	if !st.Active {
		return nil, ErrUnauthorized
	}
	if st.Role != "" { // lookup yoksa token rolü kalır
		claims.Role = st.Role
	}
	return claims, nil
}
