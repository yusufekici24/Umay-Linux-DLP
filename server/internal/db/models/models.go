package models

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type AgentGroup struct {
	ID          uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	Name        string    `gorm:"not null;uniqueIndex" json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Agent struct {
	ID           string          `gorm:"type:uuid;primaryKey" json:"id"`
	Hostname     string          `gorm:"not null" json:"hostname"`
	IPAddress    string          `json:"ip_address"`
	CertSerial   string          `gorm:"uniqueIndex" json:"cert_serial"`
	HardwareID   string          `gorm:"index" json:"hardware_id"`
	OSVersion    string          `json:"os_version"`
	AgentVersion string          `json:"agent_version"`
	Status       string          `gorm:"default:'active'" json:"status"`
	GroupID      *uint           `gorm:"index" json:"group_id"`
	Group        *AgentGroup     `gorm:"foreignKey:GroupID" json:"group,omitempty"`
	LastSeen     time.Time       `json:"last_seen"`
	HealthData   json.RawMessage `gorm:"type:jsonb" json:"health_data,omitempty"`
	HealthAt     *time.Time      `json:"health_at,omitempty"`
	// Audit anchoring: ajanın heartbeat ile gönderdiği tamper-evident audit
	// günlüğünün başlığı (head). Sunucu bunu saklayıp seq gerilemesini (yerel
	// günlüğün budanması/sıfırlanması) veya aynı seq için hash değişimini
	// (yeniden yazım) tespit eder — yerel kurcalamaya karşı uzaktan kanıt
	// (ISO 27001 A.8.15 / A.12.4). AuditAnomalyAt en son anomali tespitidir.
	AuditSeq       uint64     `gorm:"default:0" json:"audit_seq"`
	AuditHash      string     `json:"audit_hash"`
	AuditHeadAt    *time.Time `json:"audit_head_at,omitempty"`
	AuditAnomalyAt *time.Time `json:"audit_anomaly_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

func (a *Agent) BeforeCreate(tx *gorm.DB) error {
	if a.ID == "" {
		a.ID = uuid.New().String()
	}
	return nil
}

type Event struct {
	ID        string          `gorm:"type:uuid;primaryKey" json:"id"`
	AgentID   string          `gorm:"type:uuid;not null;index" json:"agent_id"`
	Agent     Agent           `gorm:"foreignKey:AgentID" json:"-"`
	Type      string          `gorm:"not null;index" json:"type"`
	Severity  string          `gorm:"not null;index" json:"severity"`
	Details   json.RawMessage `gorm:"type:jsonb" json:"details"`
	Timestamp time.Time       `gorm:"index" json:"timestamp"`
	CreatedAt time.Time       `json:"created_at"`
}

func (e *Event) BeforeCreate(tx *gorm.DB) error {
	if e.ID == "" {
		e.ID = uuid.New().String()
	}
	return nil
}

type Policy struct {
	ID         uint            `gorm:"primaryKey;autoIncrement" json:"id"`
	Name       string          `gorm:"not null" json:"name"`
	AgentID    *string         `gorm:"index" json:"agent_id"`
	GroupID    *uint           `gorm:"index" json:"group_id"`
	Rules      json.RawMessage `gorm:"type:jsonb;not null;default:'[]'" json:"rules"`
	Exclusions json.RawMessage `gorm:"type:jsonb;not null;default:'[]'" json:"exclusions"`
	Enabled    bool            `gorm:"default:true" json:"enabled"`
	Version    int             `gorm:"default:1" json:"version"`
	UpdatedBy  string          `json:"updated_by"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

type Alert struct {
	ID             string     `gorm:"type:uuid;primaryKey" json:"id"`
	EventID        string     `gorm:"type:uuid;not null;index" json:"event_id"`
	Event          *Event     `gorm:"foreignKey:EventID" json:"event,omitempty"`
	Severity       string     `gorm:"not null" json:"severity"`
	Acknowledged   bool       `gorm:"default:false;index" json:"acknowledged"`
	AcknowledgedBy string     `json:"acknowledged_by"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`
	// Triyaj iş akışı (ISO 27001 A.5.25/A.5.26 — olay değerlendirme ve müdahale).
	// Status: open | investigating | resolved | false_positive.
	Status     string     `gorm:"default:'open';index" json:"status"`
	AssignedTo string     `gorm:"index" json:"assigned_to"`
	Resolution string     `gorm:"type:text" json:"resolution"`
	ResolvedBy string     `json:"resolved_by"`
	ResolvedAt *time.Time `json:"resolved_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// AlertComment triyaj sırasında analistlerin bıraktığı notlar.
type AlertComment struct {
	ID        uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	AlertID   string    `gorm:"type:uuid;not null;index" json:"alert_id"`
	Author    string    `gorm:"not null" json:"author"`
	Body      string    `gorm:"type:text;not null" json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

func (a *Alert) BeforeCreate(tx *gorm.DB) error {
	if a.ID == "" {
		a.ID = uuid.New().String()
	}
	return nil
}

type AuditLog struct {
	ID         uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	ActorType  string    `gorm:"not null" json:"actor_type"`
	ActorID    string    `gorm:"not null;index" json:"actor_id"`
	Action     string    `gorm:"not null" json:"action"`
	Resource   string    `json:"resource"`
	ResourceID string    `json:"resource_id"`
	IPAddress  string    `json:"ip_address"`
	Details    string    `gorm:"type:text" json:"details"`
	Timestamp  time.Time `gorm:"index" json:"timestamp"`
	// PrevHash/Hash: SHA-256 hash zinciri (bkz. auditchain.go). Göç öncesi kayıtlarda boştur.
	PrevHash string `gorm:"size:64" json:"prev_hash"`
	Hash     string `gorm:"size:64" json:"hash"`
}

type AppSetting struct {
	Key       string    `gorm:"primaryKey" json:"key"`
	Value     string    `gorm:"type:text;not null" json:"value"`
	Encrypted bool      `gorm:"default:false" json:"-"`
	UpdatedAt time.Time `json:"updated_at"`
}

type AdminUser struct {
	ID           string `gorm:"type:uuid;primaryKey" json:"id"`
	Username     string `gorm:"not null;uniqueIndex" json:"username"`
	Email        string `gorm:"uniqueIndex" json:"email"`
	PasswordHash string `gorm:"not null" json:"-"`
	Role         string `gorm:"default:'analyst'" json:"role"`
	Active       bool   `gorm:"default:true" json:"active"`
	// AuthSource hesabın kimlik kaynağı: "local" (parolalı) | "ldap" | "kerberos". Mevcut
	// kayıtlar AutoMigrate ile "local" olur (LDAP'a düşme yalnızca "ldap" için).
	AuthSource string     `gorm:"not null;default:'local'" json:"auth_source"`
	LastLogin  *time.Time `json:"last_login"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`

	// MFA (TOTP). MFASecret secret paketiyle şifrelidir; kurulum başlatılıp henüz
	// doğrulanmadıysa MFAEnabled=false ile dolu olabilir. MFARecoveryCodes bcrypt özetlerinin JSON dizisi.
	MFAEnabled       bool   `gorm:"not null;default:false" json:"mfa_enabled"`
	MFASecret        string `json:"-"`
	MFALastStep      int64  `gorm:"not null;default:0" json:"-"`
	MFARecoveryCodes string `gorm:"type:text" json:"-"`
	// TokensValidAfter: bu andan önce üretilmiş tüm token'lar geçersiz (parola/MFA sıfırlama, pasifleştirme).
	TokensValidAfter *time.Time `json:"-"`
}

const (
	AuthSourceLDAP     = "ldap"
	AuthSourceKerberos = "kerberos"
)

func (u *AdminUser) BeforeCreate(tx *gorm.DB) error {
	if u.ID == "" {
		u.ID = uuid.New().String()
	}
	return nil
}

type AdminRole struct {
	Name        string          `gorm:"primaryKey" json:"name"`
	Description string          `json:"description"`
	Screens     json.RawMessage `gorm:"type:jsonb;default:'[]'" json:"screens"`
	System      bool            `gorm:"default:false" json:"system"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// RevokedCert iptal edilen ajan sertifikalarını tutar (CRL kaynağı). mTLS
// el sıkışmasında sunulan istemci sertifikasının seri numarası bu listeye
// karşı kontrol edilir; iptal edilmişse bağlantı reddedilir (ISO 27001 A.5.33).
type RevokedCert struct {
	Serial    string    `gorm:"primaryKey" json:"serial"`
	AgentID   string    `gorm:"index" json:"agent_id"`
	Hostname  string    `json:"hostname"`
	Reason    string    `json:"reason"`
	RevokedBy string    `json:"revoked_by"`
	RevokedAt time.Time `json:"revoked_at"`
}

// Rollout aşamalı (canary) ajan güncellemesi: güncelleme önce ajanların bir
// alt kümesine (canary) gönderilir, bir bekleme (soak) süresi boyunca izlenir;
// canary sağlıklıysa kalan ajanlara otomatik/manuel terfi edilir. Toplu
// güncellemede bozuk sürümün tüm filoyu düşürmesini önler.
type Rollout struct {
	ID          uint   `gorm:"primaryKey;autoIncrement" json:"id"`
	TargetVer   string `gorm:"not null" json:"target_version"`
	DownloadURL string `json:"download_url"`
	ExpectedSHA string `json:"expected_sha256"`
	Signature   string `gorm:"type:text" json:"signature"`
	GroupID     *uint  `gorm:"index" json:"group_id"`
	// Status: canary | soaking | promoting | completed | failed | aborted
	Status        string          `gorm:"default:'canary';index" json:"status"`
	CanaryPercent int             `gorm:"default:10" json:"canary_percent"`
	SoakMinutes   int             `gorm:"default:30" json:"soak_minutes"`
	CanaryAgents  json.RawMessage `gorm:"type:jsonb;default:'[]'" json:"canary_agents"`
	TotalAgents   int             `json:"total_agents"`
	CanaryCount   int             `json:"canary_count"`
	PromotedCount int             `json:"promoted_count"`
	StatusReason  string          `json:"status_reason"`
	CreatedBy     string          `json:"created_by"`
	CanaryAt      *time.Time      `json:"canary_at"`
	PromotedAt    *time.Time      `json:"promoted_at"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// FileFingerprint korunan doküman parmak izi: yönetici referans dokümanı
// yükler, sunucu metnini çıkarıp normalize eder ve içerik-tanımlı parçalara
// böler. Parça hash'leri ajanlara senkronize edilir; ajan taranan dosyaların
// birebir/kısmi kopyalarını tespit eder (bkz. api/fpchunk.go).
type FileFingerprint struct {
	ID          uint            `gorm:"primaryKey;autoIncrement" json:"id"`
	Name        string          `gorm:"not null" json:"name"`
	Category    string          `json:"category"`
	Hash        string          `gorm:"uniqueIndex;not null" json:"hash"`
	ChunkHashes json.RawMessage `gorm:"type:jsonb;not null;default:'[]'" json:"chunk_hashes"`
	ChunkCount  int             `json:"chunk_count"`
	SizeBytes   int64           `json:"size_bytes"`
	Filename    string          `json:"filename"`
	CreatedBy   string          `json:"created_by"`
	CreatedAt   time.Time       `json:"created_at"`
}

// EnrollmentToken: Token sütunu ham token'ı DEĞİL, SHA-256 özetini (hex) tutar
// (Hashed=true). Ham değer yalnızca oluşturulurken bir kez gösterilir.
type EnrollmentToken struct {
	ID          string    `gorm:"type:uuid;primaryKey" json:"id"`
	Token       string    `gorm:"not null;uniqueIndex" json:"-"`
	Hashed      bool      `gorm:"not null;default:false" json:"-"`
	Description string    `json:"description"`
	MaxUses     int       `gorm:"default:1" json:"max_uses"`
	UsedCount   int       `gorm:"default:0" json:"used_count"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// Toplu kayıt (agent paketi) token'ları: her paket indirmede yeni üretilir.
const (
	MassEnrollDescription = "mass-enrollment"
	MassEnrollTTL         = 30 * 24 * time.Hour
	MassEnrollMaxUses     = 100
)

// HashEnrollmentToken ham token'ın DB'de saklanan hex SHA-256 özetini döner.
func HashEnrollmentToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// TokenMatches ham token'ı saklı özetle sabit zamanlı karşılaştırır.
func (t *EnrollmentToken) TokenMatches(raw string) bool {
	return subtle.ConstantTimeCompare([]byte(t.Token), []byte(HashEnrollmentToken(raw))) == 1
}

func (t *EnrollmentToken) BeforeCreate(tx *gorm.DB) error {
	if t.ID == "" {
		t.ID = uuid.New().String()
	}
	return nil
}

func (t *EnrollmentToken) IsValid() bool {
	if t.MaxUses >= 0 && t.UsedCount >= t.MaxUses {
		return false
	}
	return time.Now().Before(t.ExpiresAt)
}
