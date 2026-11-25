package models

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Audit hash zinciri: her kayıt, kendinden önceki hash'li kaydın hash'ini (PrevHash)
// kanonik serileştirmesine katar; bir kaydın değiştirilmesi/silinmesi sonraki zinciri kırar.
// Yazım BeforeCreate/AfterCreate kancalarında olduğundan AuditLog'u yaratan her yer
// (writeAudit, worker'lar) zincire otomatik dahildir. Sıra, işlem sonuna kadar tutulan
// PostgreSQL advisory kilidiyle serileştirilir (zincir dallanmaz).

const (
	// AuditGenesis zincirdeki ilk kaydın PrevHash'i (göç anı; öncesi hash'sizdir).
	AuditGenesis = "genesis"
	// AuditAnchorKey (AppSetting) retention zincir başını kaydırırsa silinen son kaydın hash'ini tutar.
	AuditAnchorKey = "audit_chain_anchor"

	auditLockKey = 0x4c444c5041554431 // "LDLPAUD1"
	auditTimeFmt = "2006-01-02T15:04:05.000000Z"
)

// AuditCanonical hash girdisi: sabit sürüm + alanlar strconv.Quote ile (belirsizlik yok), \n ile ayrılır.
// Zaman UTC ve mikrosaniye (PostgreSQL hassasiyeti) olarak sabitlenir.
func AuditCanonical(a AuditLog, prevHash string) string {
	f := []string{
		"v1", strconv.FormatUint(uint64(a.ID), 10), a.Timestamp.UTC().Format(auditTimeFmt),
		a.ActorType, a.ActorID, a.Action, a.Resource, a.ResourceID, a.Details, a.IPAddress, prevHash,
	}
	for i := range f {
		f[i] = strconv.Quote(f[i])
	}
	return strings.Join(f, "\n")
}

// AuditHash kaydın SHA-256 özeti (hex).
func AuditHash(a AuditLog, prevHash string) string {
	sum := sha256.Sum256([]byte(AuditCanonical(a, prevHash)))
	return hex.EncodeToString(sum[:])
}

// AuditVerifier gruplar hâlinde (id sırasıyla) zincir doğrular. Prev ilk hash'li kaydın
// beklenen PrevHash'idir (genesis ya da anchor). Göç öncesi hash'siz kayıtlar yalnızca
// ilk hash'li kayıttan ÖNCE kabul edilir.
type AuditVerifier struct {
	Prev    string
	started bool
}

// Check bir grubu doğrular; ilk kırık kaydın id'si ve nedeni döner, sağlamsa (0,"").
func (v *AuditVerifier) Check(rows []AuditLog) (uint, string) {
	for _, a := range rows {
		if a.Hash == "" {
			if v.started {
				return a.ID, "zincir başladıktan sonra hash'siz kayıt"
			}
			continue
		}
		v.started = true
		if a.PrevHash != v.Prev {
			return a.ID, "prev_hash önceki kaydın hash'iyle uyuşmuyor (kayıt silinmiş/eklenmiş olabilir)"
		}
		if AuditHash(a, a.PrevHash) != a.Hash {
			return a.ID, "hash içerikle uyuşmuyor (kayıt değiştirilmiş)"
		}
		v.Prev = a.Hash
	}
	return 0, ""
}

// VerifyAuditChain tek seferde doğrular (bkz. AuditVerifier).
func VerifyAuditChain(rows []AuditLog, expectedPrev string) (uint, string) {
	return (&AuditVerifier{Prev: expectedPrev}).Check(rows)
}

func (a *AuditLog) BeforeCreate(tx *gorm.DB) error {
	if a.Timestamp.IsZero() {
		a.Timestamp = time.Now()
	}
	a.Timestamp = a.Timestamp.UTC().Truncate(time.Microsecond)
	// xact kilidi: GORM'un varsayılan işlemi bitene (commit) kadar tutulur.
	if tx.Dialector.Name() == "postgres" {
		return tx.Exec("SELECT pg_advisory_xact_lock(?)", auditLockKey).Error
	}
	return nil
}

// AfterCreate id artık bilindiğinden zinciri bağlar (aynı işlem, kilit altında).
func (a *AuditLog) AfterCreate(tx *gorm.DB) error {
	db := tx.Session(&gorm.Session{NewDB: true})
	prev := AuditGenesis
	var last AuditLog
	switch err := db.Select("hash").Where("id < ? AND hash <> ''", a.ID).Order("id DESC").Limit(1).Take(&last).Error; {
	case err == nil:
		prev = last.Hash
	case err != gorm.ErrRecordNotFound:
		return err
	default:
		// hash'li kayıt yok: ilk kayıt. Retention zinciri kısaltmışsa anchor kullanılır.
		var s AppSetting
		if db.Where("key = ?", AuditAnchorKey).Take(&s).Error == nil && s.Value != "" {
			prev = s.Value
		}
	}
	a.PrevHash, a.Hash = prev, AuditHash(*a, prev)
	return db.Model(&AuditLog{}).Where("id = ?", a.ID).UpdateColumns(map[string]any{"prev_hash": a.PrevHash, "hash": a.Hash}).Error
}
