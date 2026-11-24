package db

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type Config struct {
	Host     string
	Port     int
	User     string
	Password string
	DBName   string
	SSLMode  string
	// SSLRootCert: verify-ca/verify-full için CA paketi (DB_SSLROOTCERT), boş olabilir.
	SSLRootCert string
}

func Connect(cfg Config) (*gorm.DB, error) {
	dsn := buildDSN(cfg)

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
		NowFunc: func() time.Time {
			return time.Now().UTC()
		},
	})
	if err != nil {
		return nil, fmt.Errorf("veritabanı bağlantısı kurulamadı: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(25)
	sqlDB.SetMaxIdleConns(5)
	sqlDB.SetConnMaxLifetime(5 * time.Minute)

	if err := migrate(db); err != nil {
		return nil, fmt.Errorf("migration hatası: %w", err)
	}

	log.Info().Msg("PostgreSQL bağlantısı kuruldu")
	return db, nil
}

// migrationLockKey: "DLPMIGRT" — tüm sunucu örnekleri aynı anahtarı kullanır.
const migrationLockKey int64 = 0x444c504d49475254

// migrate şema değişikliklerini PostgreSQL advisory lock altında çalıştırır;
// çok örnekli açılışta eşzamanlı DDL yarışını önler. Kilit oturum bazlıdır, bu
// yüzden ayrılmış tek bir bağlantıda tutulur.
func migrate(db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	ctx := context.Background()
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrationLockKey); err != nil {
		return fmt.Errorf("migration kilidi alınamadı: %w", err)
	}
	defer conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", migrationLockKey) //nolint:errcheck

	if err := autoMigrate(db); err != nil {
		return err
	}
	return runMigrations(db, codeMigrations)
}

func autoMigrate(db *gorm.DB) error {
	return db.AutoMigrate(
		&models.AgentGroup{},
		&models.Agent{},
		&models.Event{},
		&models.Policy{},
		&models.Alert{},
		&models.AlertComment{},
		&models.AuditLog{},
		&models.AdminUser{},
		&models.AdminRole{},
		&models.AppSetting{},
		&models.EnrollmentToken{},
		&models.RevokedCert{},
		&models.FileFingerprint{},
		&models.Rollout{},
	)
}

// SchemaVersion: uygulanan kod içi migration adımlarının kaydı.
type SchemaVersion struct {
	Version   int `gorm:"primaryKey;autoIncrement:false"`
	Name      string
	AppliedAt time.Time
}

func (SchemaVersion) TableName() string { return "schema_version" }

// Migration AutoMigrate'ten sonra bir kez çalışan sıralı adımdır.
// Yeni adım ekleme: docs/VERITABANI-MIGRATION.md
type Migration struct {
	Version int // kesin artan, boşluk olabilir ama tekrar edemez
	Name    string
	Up      func(tx *gorm.DB) error // idempotent yazılmalı
}

// codeMigrations bilerek boş başlar.
var codeMigrations = []Migration{}

// validateMigrations: sürümler pozitif, kesin artan (sıralı + tekil) olmalı.
func validateMigrations(ms []Migration) error {
	prev := 0
	for _, m := range ms {
		if m.Version <= prev {
			return fmt.Errorf("migration %d (%s): sürüm kesin artan olmalı (önceki %d)", m.Version, m.Name, prev)
		}
		if m.Up == nil {
			return fmt.Errorf("migration %d (%s): Up boş", m.Version, m.Name)
		}
		prev = m.Version
	}
	return nil
}

// pendingMigrations uygulanmamış adımları sırayla döndürür.
func pendingMigrations(ms []Migration, applied map[int]bool) []Migration {
	var out []Migration
	for _, m := range ms {
		if !applied[m.Version] {
			out = append(out, m)
		}
	}
	return out
}

func runMigrations(db *gorm.DB, ms []Migration) error {
	if err := validateMigrations(ms); err != nil {
		return err
	}
	if err := db.AutoMigrate(&SchemaVersion{}); err != nil {
		return err
	}
	var rows []SchemaVersion
	if err := db.Find(&rows).Error; err != nil {
		return err
	}
	applied := make(map[int]bool, len(rows))
	for _, r := range rows {
		applied[r.Version] = true
	}
	for _, m := range pendingMigrations(ms, applied) {
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := m.Up(tx); err != nil {
				return err
			}
			return tx.Create(&SchemaVersion{Version: m.Version, Name: m.Name, AppliedAt: time.Now().UTC()}).Error
		})
		if err != nil {
			return fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
		}
		log.Info().Int("version", m.Version).Str("name", m.Name).Msg("migration uygulandı")
	}
	return nil
}

// buildDSN libpq anahtar=değer DSN'i üretir; değerler tırnaklanır (boşluklu/tırnaklı
// parola veya yol DSN'i bozmasın, başka anahtar enjekte edilemesin).
func buildDSN(cfg Config) string {
	q := func(v string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
	}
	dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s TimeZone=UTC",
		q(cfg.Host), cfg.Port, q(cfg.User), q(cfg.Password), q(cfg.DBName), q(cfg.SSLMode))
	if cfg.SSLRootCert != "" {
		dsn += " sslrootcert=" + q(cfg.SSLRootCert)
	}
	return dsn
}
