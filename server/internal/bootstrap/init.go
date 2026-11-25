package bootstrap

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

const adminUsername = "admin"

func Run(db *gorm.DB) error {
	if err := migrateLegacyDirectoryAccounts(db); err != nil {
		return fmt.Errorf("dizin hesabı göçü hatası: %w", err)
	}
	if err := ensureAdmin(db); err != nil {
		return fmt.Errorf("admin bootstrap hatası: %w", err)
	}
	if err := ensureDefaultSettings(db); err != nil {
		return fmt.Errorf("ayar bootstrap hatası: %w", err)
	}
	if err := ensureMassEnrollmentToken(db); err != nil {
		return fmt.Errorf("enrollment token bootstrap hatası: %w", err)
	}
	if err := ensureDefaultPolicies(db); err != nil {
		return fmt.Errorf("varsayılan politika bootstrap hatası: %w", err)
	}
	if err := ensureDefaultRoles(db); err != nil {
		return fmt.Errorf("yetki grubu bootstrap hatası: %w", err)
	}
	return nil
}

func ensureDefaultRoles(db *gorm.DB) error {
	roles := []struct {
		Name        string
		Description string
		Screens     []string
	}{
		{"admin", "Tam yetki — tüm ekranlar ve yönetim", nil},
		{"analyst", "İzleme ve raporlama", []string{"dashboard", "events", "alerts", "agents", "groups", "reports", "system"}},
		{"viewer", "Sınırlı görüntüleme (operatör)", []string{"dashboard", "alerts"}},
	}
	for _, r := range roles {
		var count int64
		db.Model(&models.AdminRole{}).Where("name = ?", r.Name).Count(&count)
		if count > 0 {
			continue
		}
		screens := []byte("[]")
		if len(r.Screens) > 0 {
			screens, _ = json.Marshal(r.Screens)
		}
		if err := db.Create(&models.AdminRole{
			Name: r.Name, Description: r.Description, Screens: screens, System: true,
		}).Error; err != nil {
			log.Warn().Err(err).Str("role", r.Name).Msg("varsayılan yetki grubu eklenemedi")
		}
	}
	return nil
}

func ensureAdmin(db *gorm.DB) error {
	var count int64
	db.Model(&models.AdminUser{}).Where("username = ?", adminUsername).Count(&count)
	if count > 0 {
		return nil
	}

	password, err := randomPassword(20)
	if err != nil {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	// Parola loga/stdout'a (journal) yazılmaz; yalnızca 0600 dosyaya. Dosya
	// kullanıcı oluşturulmadan önce yazılır: yazılamazsa admin parolasız kalmaz.
	passFile := os.Getenv("ADMIN_PASSWORD_FILE")
	if passFile == "" {
		passFile = "/var/lib/dlp-server/initial-admin-password"
	}
	if err := os.WriteFile(passFile, []byte(adminUsername+":"+password+"\n"), 0o600); err != nil {
		return fmt.Errorf("ilk admin parolası dosyaya yazılamadı (%s; ADMIN_PASSWORD_FILE ile değiştirilebilir): %w", passFile, err)
	}

	admin := models.AdminUser{
		Username:     adminUsername,
		Email:        "admin@localhost",
		PasswordHash: string(hash),
		Role:         "admin",
		Active:       true,
	}
	if err := db.Create(&admin).Error; err != nil {
		return err
	}

	log.Warn().
		Str("username", adminUsername).
		Str("password_file", passFile).
		Msg("İLK KURULUM: admin şifresi dosyaya yazıldı; okuyup girişten sonra silin")

	return nil
}

// ensureMassEnrollmentToken eski düz metin token kayıtlarını özete çevirir ve
// düz metin kopyalarını siler. Artık açılışta token üretilmez: paket indirilirken
// (api/agent_package.go) kısa ömürlü toplu token oluşturulur.
func ensureMassEnrollmentToken(db *gorm.DB) error {
	// Eski toplu token süresiz/sınırsızdı ve düz metin dağıtılmış olabilir:
	// 30 gün / 100 kullanıma indirilir (eski paketler bir süre daha çalışır).
	if err := db.Exec(`UPDATE enrollment_tokens
		SET max_uses = ?, expires_at = LEAST(expires_at, ?)
		WHERE hashed = false AND description LIKE ? AND (max_uses < 0 OR max_uses > ? OR expires_at > ?)`,
		models.MassEnrollMaxUses, time.Now().UTC().Add(models.MassEnrollTTL),
		models.MassEnrollDescription+"%", models.MassEnrollMaxUses, time.Now().UTC().Add(models.MassEnrollTTL)).Error; err != nil {
		return fmt.Errorf("eski toplu token sınırlandırılamadı: %w", err)
	}
	// Düz metin → SHA-256 (hex); tek ifade, tekrar çalıştırması zararsız.
	if err := db.Exec(`UPDATE enrollment_tokens
		SET token = encode(sha256(convert_to(token, 'UTF8')), 'hex'), hashed = true
		WHERE hashed = false`).Error; err != nil {
		return fmt.Errorf("enrollment token özet göçü başarısız: %w", err)
	}
	if err := db.Where("key = ?", "mass_enrollment_token").Delete(&models.AppSetting{}).Error; err != nil {
		return fmt.Errorf("düz metin toplu token ayarı silinemedi: %w", err)
	}
	return nil
}

func ensureDefaultPolicies(db *gorm.DB) error {
	var count int64
	db.Model(&models.Policy{}).Count(&count)
	if count > 0 {
		return nil
	}

	rules := `[
  {"id":"tckn-transfer","type":"file_transfer","pattern":"\\b[1-9][0-9]{10}\\b","action":"alert","description":"Dosyada T.C. Kimlik Numarası tespit edildi","category":"Kişisel Veri (KVKK)","tags":["kvkk","tckn","pii"]},
  {"id":"tckn-usb","type":"usb_transfer","pattern":"\\b[1-9][0-9]{10}\\b","action":"block","description":"T.C. Kimlik Numarası içeren dosya USB'ye kopyalanıyor — engellendi","category":"Kişisel Veri (KVKK)","tags":["kvkk","tckn","usb","block"]},
  {"id":"tckn-upload","type":"network_upload","pattern":"\\b[1-9][0-9]{10}\\b","action":"alert","description":"T.C. Kimlik Numarası içeren veri ağ üzerinden gönderiliyor","category":"Kişisel Veri (KVKK)","tags":["kvkk","tckn","network"]},
  {"id":"credit-card-transfer","type":"file_transfer","pattern":"\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b","action":"alert","description":"Kredi kartı numarası tespit edildi","category":"Finansal Veri","tags":["pci","kredi-karti","finansal"]},
  {"id":"credit-card-usb","type":"usb_transfer","pattern":"\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b","action":"block","description":"Kredi kartı numarası USB'ye kopyalanıyor — engellendi","category":"Finansal Veri","tags":["pci","kredi-karti","usb","block"]},
  {"id":"iban-transfer","type":"file_transfer","pattern":"\\bTR[0-9]{2}[\\s-]?(?:[0-9]{4}[\\s-]?){5}[0-9]{2}\\b","action":"alert","description":"IBAN (banka hesap numarası) tespit edildi","category":"Finansal Veri","tags":["iban","finansal","banka"]},
  {"id":"vkn-transfer","type":"file_transfer","pattern":"\\bVKN[:\\s]?[0-9]{10}\\b","action":"alert","description":"Vergi Kimlik Numarası tespit edildi","category":"Kişisel Veri (KVKK)","tags":["vkn","vergi","kurumsal"]},
  {"id":"confidential-keywords","type":"file_transfer","pattern":"(?i)(gizli|çok gizli|mahrem|hizmete özel|confidential|top secret|restricted|tasnif dışı)","action":"alert","description":"Gizlilik ibaresi içeren belge transferi","category":"Kurumsal Gizli","tags":["gizli","sınıflandırma"]},
  {"id":"confidential-usb","type":"usb_transfer","pattern":"(?i)(çok gizli|top secret|mahrem)","action":"block","description":"Çok gizli ibareli belge USB'ye kopyalanıyor — engellendi","category":"Kurumsal Gizli","tags":["gizli","usb","block"]},
  {"id":"password-in-file","type":"file_transfer","pattern":"(?i)(password|passwd|şifre|parola|secret[_\\s]?key|api[_\\s]?key|access[_\\s]?token)\\s*[:=]","action":"alert","description":"Dosyada açık şifre/API anahtarı tespit edildi","category":"Kimlik Doğrulama","tags":["sır","şifre","credential"]},
  {"id":"ssh-private-key","type":"file_access","pattern":"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----","action":"alert","description":"SSH/TLS özel anahtar dosyasına erişim","category":"Kimlik Doğrulama","tags":["ssh","private-key","credential"]},
  {"id":"private-key-usb","type":"usb_transfer","pattern":"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----","action":"block","description":"Özel anahtar dosyası USB'ye kopyalanıyor — engellendi","category":"Kimlik Doğrulama","tags":["ssh","private-key","usb","block"]},
  {"id":"aws-access-key","type":"file_transfer","pattern":"AKIA[0-9A-Z]{16}","action":"alert","description":"AWS erişim anahtarı tespit edildi","category":"Bulut Kimlik Bilgisi","tags":["aws","cloud","credential"]},
  {"id":"db-dump-upload","type":"network_upload","pattern":"(?i)\\.(sql|dump|bak|mdb|sqlite|sqlite3)$","action":"alert","description":"Veritabanı yedek/dump dosyası ağ üzerinden gönderiliyor","category":"Veritabanı Sızıntısı","tags":["veritabanı","dump","sızıntı"]},
  {"id":"source-code-leak","type":"network_upload","pattern":"(?i)(BEGIN\\s+PGP|private[_\\s]?key|TODO:\\s*SECURITY|proprietary|şirkete özel kaynak)","action":"alert","description":"Kaynak kod / fikri mülkiyet sızıntısı şüphesi","category":"Fikri Mülkiyet","tags":["kaynak-kod","ip","sızıntı"]},
  {"id":"health-data","type":"file_transfer","pattern":"(?i)(hasta\\s?no|protokol\\s?no|tanı|teşhis|reçete|ICD[\\s-]?10|tıbbi\\s?rapor|kan\\s?grubu)","action":"alert","description":"Sağlık verisi (özel nitelikli kişisel veri) tespit edildi","category":"Sağlık Verisi (KVKK m.6)","tags":["kvkk","sağlık","özel-nitelikli"]},
  {"id":"payroll-data","type":"file_transfer","pattern":"(?i)(maaş\\s?bordro|net\\s?ücret|brüt\\s?maaş|sgk\\s?primi|bordro)","action":"alert","description":"Maaş/bordro bilgisi tespit edildi","category":"İnsan Kaynakları","tags":["bordro","maaş","ik"]},
  {"id":"customer-list-upload","type":"network_upload","pattern":"(?i)(müşteri\\s?listesi|customer\\s?list|cari\\s?hesap|müşteri\\s?veritaban)","action":"alert","description":"Müşteri listesi ağ üzerinden gönderiliyor","category":"Ticari Sır","tags":["müşteri","crm","ticari-sır"]},
  {"id":"phone-bulk","type":"file_transfer","pattern":"(?i)(05[0-9]{2}[\\s-]?[0-9]{3}[\\s-]?[0-9]{2}[\\s-]?[0-9]{2})","action":"log","description":"Cep telefonu numarası tespit edildi","category":"Kişisel Veri (KVKK)","tags":["kvkk","telefon","pii"]},
  {"id":"sensitive-ext-usb","type":"usb_transfer","pattern":"(?i)\\.(pem|key|p12|pfx|kdbx|keychain)$","action":"block","description":"Hassas anahtar/parola dosyası USB'ye kopyalanıyor — engellendi","category":"Kimlik Doğrulama","tags":["anahtar","usb","block"]},
  {"id":"archive-large-upload","type":"network_upload","pattern":"(?i)\\.(zip|rar|7z|tar\\.gz|tgz)$","action":"log","description":"Sıkıştırılmış arşiv ağ üzerinden gönderiliyor (inceleme için kayıt)","category":"Veri Çıkışı İzleme","tags":["arşiv","exfiltration"]}
]`

	exclusions := `[
  {"type":"path","value":"/var/log/"},
  {"type":"path","value":"/usr/share/"},
  {"type":"process","value":"dlp-agent"}
]`

	policy := models.Policy{
		Name:       "LinuxDLP Varsayılan Politika Seti (KVKK & Güvenlik)",
		AgentID:    nil,
		Rules:      json.RawMessage(rules),
		Exclusions: json.RawMessage(exclusions),
		Enabled:    true,
		Version:    1,
		UpdatedBy:  "system",
	}
	if err := db.Create(&policy).Error; err != nil {
		return err
	}
	log.Info().Int("rules", 21).Msg("varsayılan politika seti yüklendi (KVKK & güvenlik)")
	return nil
}

func ensureDefaultSettings(db *gorm.DB) error {
	defaults := []models.AppSetting{
		{Key: "agent_log_buffer_mb", Value: "1024"},
		{Key: "agent_heartbeat_interval_sec", Value: "60"},
		{Key: "session_timeout_min", Value: "60"},
		{Key: "password_min_length", Value: "12"},
		{Key: "mfa_required_for_admin", Value: "false"},
		{Key: "max_events_per_page", Value: "100"},
		{Key: "alert_retention_days", Value: "365"},
		{Key: "event_retention_days", Value: "365"},

		// Zamanlanmış özet raporları (worker/scheduled_report.go)
		{Key: "scheduled_report_enabled", Value: "false"},
		{Key: "scheduled_report_frequency", Value: "weekly"},
		{Key: "scheduled_report_hour", Value: "8"},
		{Key: "scheduled_report_recipients", Value: ""},

		{Key: "data_masking_enabled", Value: "true"},
		{Key: "usb_control", Value: `{"mode":"off","allowlist":[]}`},
		{Key: "server_external_ip", Value: ""},
		{Key: "server_agent_port", Value: "8443"},
		{Key: "server_admin_port", Value: "9443"},
		{Key: "ldap_enabled", Value: "false"},
		{Key: "ldap_url", Value: ""},
		{Key: "ldap_bind_dn", Value: ""},
		{Key: "ldap_bind_password", Value: "", Encrypted: true},
		{Key: "ldap_base_dn", Value: ""},
		{Key: "ldap_user_filter", Value: "(objectClass=person)"},
		{Key: "ldap_group_filter", Value: "(objectClass=groupOfNames)"},
		{Key: "ldap_attr_username", Value: "sAMAccountName"},
		{Key: "ldap_attr_email", Value: "mail"},
		{Key: "ldap_attr_display_name", Value: "displayName"},
		{Key: "ldap_tls", Value: "true"},

		{Key: "kerberos_enabled", Value: "false"},
		{Key: "kerberos_realm", Value: ""},
		{Key: "kerberos_spn", Value: ""},
		{Key: "kerberos_keytab_b64", Value: "", Encrypted: true},

		{Key: "smtp_enabled", Value: "false"},
		{Key: "smtp_host", Value: ""},
		{Key: "smtp_port", Value: "587"},
		{Key: "smtp_encryption", Value: "starttls"},
		{Key: "smtp_auth_mode", Value: "plain"},
		{Key: "smtp_username", Value: ""},
		{Key: "smtp_password", Value: "", Encrypted: true},
		{Key: "smtp_from", Value: ""},
		{Key: "alert_email_recipients", Value: ""},

		{Key: "webhook_enabled", Value: "false"},
		{Key: "webhook_url", Value: ""},
		{Key: "webhook_method", Value: "POST"},
		{Key: "webhook_headers", Value: "", Encrypted: true},

		{Key: "alert_email_subject_template", Value: ""},
		{Key: "alert_email_body_template", Value: ""},
		{Key: "syslog_enabled", Value: "false"},
		{Key: "opensearch_enabled", Value: "false"},
		{Key: "opensearch_url", Value: "http://localhost:9200"},
		{Key: "opensearch_index", Value: "linuxdlp-events"},
	}

	for _, s := range defaults {
		var existing models.AppSetting
		err := db.Where("key = ?", s.Key).First(&existing).Error
		if err == gorm.ErrRecordNotFound {
			if err := db.Create(&s).Error; err != nil {
				log.Warn().Err(err).Str("key", s.Key).Msg("varsayılan ayar eklenemedi")
			}
		}
	}
	return nil
}

func randomPassword(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := base64.URLEncoding.EncodeToString(b)
	if len(s) > length {
		s = s[:length]
	}
	return s, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// legacyDirectoryPasswords 1.1.2 öncesi LDAP/Kerberos otomatik hesaplarına verilen
// sabit (herkesçe bilinen) parolalar → hesabın gerçek kaynağı.
var legacyDirectoryPasswords = map[string]string{
	"ldap-auth-only":    models.AuthSourceLDAP,
	"kerberos-sso-only": models.AuthSourceKerberos,
}

// migrateLegacyDirectoryAccounts eski dizin hesaplarını bulur: kaynağını düzeltir ve
// bilinen sabit parolayı kullanılamaz bir özetle değiştirir. Aksi halde bu hesaplar
// "local" sayılıp sabit parolayla yerel giriş yapılabilirdi. Sabit parolalar
// bcrypt.MinCost ile üretildiği için yalnızca o maliyetteki özetler denenir.
func migrateLegacyDirectoryAccounts(db *gorm.DB) error {
	var users []models.AdminUser
	if err := db.Where("auth_source = ? OR auth_source IS NULL OR auth_source = ''", "local").Find(&users).Error; err != nil {
		return err
	}
	for _, u := range users {
		source := legacyDirectorySource(u.PasswordHash)
		if source == "" {
			continue
		}
		hash, err := unusablePasswordHash()
		if err != nil {
			return err
		}
		if err := db.Model(&models.AdminUser{}).Where("id = ?", u.ID).
			Updates(map[string]any{"auth_source": source, "password_hash": hash}).Error; err != nil {
			return err
		}
		log.Info().Str("username", u.Username).Str("auth_source", source).Msg("eski dizin hesabı göç ettirildi (sabit parola kaldırıldı)")
	}
	return nil
}

// legacyDirectorySource özet bilinen sabit parolalardan birine aitse kaynağını, değilse "" döner.
func legacyDirectorySource(hash string) string {
	if c, err := bcrypt.Cost([]byte(hash)); err != nil || c != bcrypt.MinCost {
		return ""
	}
	for pw, source := range legacyDirectoryPasswords {
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil {
			return source
		}
	}
	return ""
}

func unusablePasswordHash() (string, error) {
	p, err := randomHex(32)
	if err != nil {
		return "", err
	}
	h, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.MinCost)
	return string(h), err
}
