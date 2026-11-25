package notify

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/syslog"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/secret"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

type Config struct {
	Email   EmailConfig
	Syslog  SyslogConfig
	Webhook WebhookConfig
	Splunk  SplunkConfig
	QRadar  QRadarConfig
}

type EmailConfig struct {
	Enabled    bool
	SMTPHost   string
	SMTPPort   int
	Username   string
	Password   string
	From       string
	Recipients []string
}

type SplunkConfig struct {
	Enabled    bool
	HECURL     string
	Token      string
	Index      string
	Source     string
	SourceType string
	Host       string
	VerifyTLS  bool
}

type QRadarConfig struct {
	Enabled  bool
	Network  string
	Address  string
	Tag      string
	Priority syslog.Priority
}

type SyslogConfig struct {
	Enabled  bool
	Network  string
	Address  string
	Priority syslog.Priority
	Tag      string
}

type WebhookConfig struct {
	Enabled bool
	URL     string
	Method  string
	Headers string
}

type Notifier struct {
	cfg        Config
	db         *gorm.DB
	syslog     *syslog.Writer
	qradar     *syslog.Writer
	httpClient *http.Client
}

func (n *Notifier) WithDB(db *gorm.DB) *Notifier {
	n.db = db
	if n.httpClient == nil {
		n.httpClient = &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		}
	}
	return n
}

func New(cfg Config) (*Notifier, error) {
	n := &Notifier{cfg: cfg}

	if cfg.Syslog.Enabled {
		tag := cfg.Syslog.Tag
		if tag == "" {
			tag = "linuxdlp"
		}
		w, err := syslog.Dial(cfg.Syslog.Network, cfg.Syslog.Address,
			syslog.LOG_WARNING|syslog.LOG_DAEMON, tag)
		if err != nil {
			log.Warn().Err(err).Msg("syslog bağlantısı kurulamadı, devre dışı")
		} else {
			n.syslog = w
			log.Info().Msg("Syslog bildirimi etkin")
		}
	}

	if cfg.QRadar.Enabled {
		tag := cfg.QRadar.Tag
		if tag == "" {
			tag = "linuxdlp-qradar"
		}
		w, err := syslog.Dial(cfg.QRadar.Network, cfg.QRadar.Address,
			cfg.QRadar.Priority|syslog.LOG_DAEMON, tag)
		if err != nil {
			log.Warn().Err(err).Msg("QRadar syslog bağlantısı kurulamadı, devre dışı")
		} else {
			n.qradar = w
			log.Info().Msg("QRadar syslog bildirimi etkin")
		}
	}

	if (cfg.Webhook.Enabled && cfg.Webhook.URL != "") || (cfg.Splunk.Enabled && cfg.Splunk.HECURL != "" && cfg.Splunk.Token != "") {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.Splunk.Enabled && !cfg.Splunk.VerifyTLS {
			tlsCfg.InsecureSkipVerify = true
		}
		n.httpClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	}

	return n, nil
}

// SendAlert alarmı yapılandırılmış kanallara gönderir. En az bir kanal denendi
// ve hiçbiri başarılı olmadıysa hata döner (worker yeniden dener). Kısmi
// başarıda nil döner: çalışan kanala tekrar tekrar bildirim gitmesin.
func (n *Notifier) SendAlert(alert models.Alert, event models.Event) error {

	if n.db != nil {
		return n.sendAlertDynamic(alert, event)
	}

	msg := syslogAlertMsg(alert, event)
	attempted, ok := 0, 0
	var lastErr error
	try := func(name string, err error) {
		attempted++
		if err != nil {
			lastErr = err
			log.Error().Err(err).Msg(name + " bildirimi gönderilemedi")
			return
		}
		ok++
	}

	if n.cfg.Email.Enabled {
		try("email", n.sendEmail("DLP Kritik Alarm", msg))
	}
	if n.syslog != nil {
		try("syslog", n.syslog.Warning(msg))
	}
	if n.httpClient != nil {
		try("webhook", n.sendWebhook(alert, event))
	}
	if n.cfg.Splunk.Enabled {
		try("Splunk HEC", n.sendSplunk(alert, event))
	}
	if n.qradar != nil {
		try("QRadar", n.sendQRadar(alert, event))
	}

	log.Warn().Str("alert_id", alert.ID).Str("event_type", event.Type).Msg("alarm bildirim gönderildi")
	if attempted > 0 && ok == 0 {
		return fmt.Errorf("alarm hiçbir kanala iletilemedi: %w", lastErr)
	}
	return nil
}

func (n *Notifier) sendEmail(subject, body string) error {
	cfg := n.cfg.Email
	if len(cfg.Recipients) == 0 {
		return nil
	}

	addr := fmt.Sprintf("%s:%d", cfg.SMTPHost, cfg.SMTPPort)
	auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.SMTPHost)

	recipients, err := parseRecipients(cfg.Recipients)
	if err != nil {
		return err
	}
	msg := buildMIMEMessage(cfg.From, recipients, subject, body)

	tlsCfg := &tls.Config{
		ServerName: cfg.SMTPHost,
		MinVersion: tls.VersionTLS12,
	}

	conn, err := tls.Dial("tcp", addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("SMTP bağlantı hatası: %w", err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, cfg.SMTPHost)
	if err != nil {
		return err
	}
	defer client.Quit()

	if err := client.Auth(auth); err != nil {
		return err
	}
	if err := client.Mail(cfg.From); err != nil {
		return err
	}
	for _, to := range recipients {
		if err := client.Rcpt(to); err != nil {
			return err
		}
	}

	w, err := client.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(w, msg)
	if err != nil {
		return err
	}
	return w.Close()
}

func (n *Notifier) sendWebhook(alert models.Alert, event models.Event) error {
	if !n.cfg.Webhook.Enabled || n.cfg.Webhook.URL == "" {
		return nil
	}

	payload := map[string]any{
		"alert": alert,
		"event": event,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	method := strings.ToUpper(n.cfg.Webhook.Method)
	if method == "" {
		method = http.MethodPost
	}

	req, err := http.NewRequest(method, n.cfg.Webhook.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for _, header := range strings.Split(n.cfg.Webhook.Headers, "\n") {
		header = strings.TrimSpace(header)
		if header == "" {
			continue
		}
		parts := strings.SplitN(header, ":", 2)
		if len(parts) != 2 {
			continue
		}
		req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
	}

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook beklenmeyen durum: %d", resp.StatusCode)
	}

	return nil
}

func (n *Notifier) sendSplunk(alert models.Alert, event models.Event) error {
	if !n.cfg.Splunk.Enabled || n.cfg.Splunk.HECURL == "" || n.cfg.Splunk.Token == "" {
		return nil
	}

	timeValue := time.Now().UTC().Unix()
	payload := map[string]any{
		"time":       timeValue,
		"host":       n.cfg.Splunk.Host,
		"source":     n.cfg.Splunk.Source,
		"sourcetype": n.cfg.Splunk.SourceType,
		"index":      n.cfg.Splunk.Index,
		"event": map[string]any{
			"type":  "dlp_alert",
			"alert": alert,
			"event": event,
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, n.cfg.Splunk.HECURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", fmt.Sprintf("Splunk %s", n.cfg.Splunk.Token))

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("Splunk HEC beklenmeyen durum: %d", resp.StatusCode)
	}

	return nil
}

func (n *Notifier) sendQRadar(alert models.Alert, event models.Event) error {
	if n.qradar == nil {
		return nil
	}

	payload := map[string]any{
		"type":  "dlp_alert",
		"alert": alert,
		"event": event,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	message := fmt.Sprintf("%s %s", n.cfg.QRadar.Tag, string(body))
	return n.qradar.Warning(message)
}

func (n *Notifier) sendAlertDynamic(alert models.Alert, event models.Event) error {
	sent := false
	var lastErr error

	if n.settingBool("smtp_enabled") {

		vars := alertTemplateVars(alert, event)
		subjectTmpl := n.setting("alert_email_subject_template")
		if subjectTmpl == "" {
			subjectTmpl = DefaultAlertSubjectTemplate
		}
		bodyTmpl := n.setting("alert_email_body_template")
		if bodyTmpl == "" {
			bodyTmpl = DefaultAlertBodyTemplate
		}
		subject := renderTemplate(subjectTmpl, vars)
		body := renderTemplate(bodyTmpl, vars)
		if err := n.SendEmailDynamic(subject, body); err != nil {
			log.Error().Err(err).Msg("email bildirimi gönderilemedi")
			lastErr = err
		} else {
			sent = true
		}
	}

	if n.settingBool("webhook_enabled") {
		if err := n.sendWebhookDynamic(alert, event); err != nil {
			log.Error().Err(err).Msg("webhook bildirimi gönderilemedi")
			lastErr = err
		} else {
			sent = true
		}
	}

	if n.syslog != nil {
		_ = n.syslog.Warning(syslogAlertMsg(alert, event))
	}

	log.Warn().
		Str("alert_id", alert.ID).
		Str("event_type", event.Type).
		Bool("delivered", sent).
		Msg("alarm işlendi")
	if !sent && lastErr != nil {
		return fmt.Errorf("alarm hiçbir kanala iletilemedi: %w", lastErr)
	}
	return nil
}

type smtpParams struct {
	host       string
	port       string
	encryption string
	authMode   string
	username   string
	password   string
	from       string
	recipients []string
	subject    string
	body       string
}

func (n *Notifier) SendEmailDynamic(subject, body string) error {
	host := n.setting("smtp_host")
	from := n.setting("smtp_from")
	recipientsRaw := n.setting("alert_email_recipients")
	if host == "" {
		return fmt.Errorf("SMTP sunucu adresi (smtp_host) tanımlı değil")
	}
	if from == "" {
		return fmt.Errorf("gönderen adresi (smtp_from) tanımlı değil")
	}
	recipients := splitAndTrim(recipientsRaw)
	if len(recipients) == 0 {
		return fmt.Errorf("alıcı adresi (alert_email_recipients) tanımlı değil")
	}

	port := n.setting("smtp_port")
	if port == "" {
		port = "587"
	}
	encryption := n.setting("smtp_encryption")
	if encryption == "" {
		encryption = "starttls"
	}
	authMode := n.setting("smtp_auth_mode")
	if authMode == "" {
		authMode = "plain"
	}

	return sendSMTP(smtpParams{
		host:       host,
		port:       port,
		encryption: encryption,
		authMode:   authMode,
		username:   n.setting("smtp_username"),
		password:   n.setting("smtp_password"),
		from:       from,
		recipients: recipients,
		subject:    subject,
		body:       body,
	})
}

func (n *Notifier) SendEmailToRecipients(recipients []string, subject, body string) error {
	host := n.setting("smtp_host")
	from := n.setting("smtp_from")
	if host == "" || from == "" {
		return fmt.Errorf("SMTP ayarları eksik (smtp_host/smtp_from)")
	}
	if len(recipients) == 0 {
		return fmt.Errorf("en az bir alıcı gerekli")
	}
	port := n.setting("smtp_port")
	if port == "" {
		port = "587"
	}
	encryption := n.setting("smtp_encryption")
	if encryption == "" {
		encryption = "starttls"
	}
	authMode := n.setting("smtp_auth_mode")
	if authMode == "" {
		authMode = "plain"
	}
	return sendSMTP(smtpParams{
		host:       host,
		port:       port,
		encryption: encryption,
		authMode:   authMode,
		username:   n.setting("smtp_username"),
		password:   n.setting("smtp_password"),
		from:       from,
		recipients: recipients,
		subject:    subject,
		body:       body,
	})
}

func sendSMTP(p smtpParams) error {
	addr := net.JoinHostPort(p.host, p.port)
	recipients, err := parseRecipients(p.recipients)
	if err != nil {
		return err
	}
	p.recipients = recipients
	message := buildMIMEMessage(p.from, p.recipients, p.subject, p.body)

	var client *smtp.Client

	switch p.encryption {
	case "tls":

		conn, derr := tls.Dial("tcp", addr, &tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12})
		if derr != nil {
			return fmt.Errorf("TLS bağlantı hatası: %w", derr)
		}
		client, err = smtp.NewClient(conn, p.host)
	default:

		client, err = smtp.Dial(addr)
	}
	if err != nil {
		return fmt.Errorf("SMTP bağlantı hatası: %w", err)
	}
	defer client.Close()

	if p.encryption == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: p.host, MinVersion: tls.VersionTLS12}); err != nil {
				return fmt.Errorf("STARTTLS hatası: %w", err)
			}
		} else {
			return fmt.Errorf("sunucu STARTTLS desteklemiyor (smtp_encryption=none deneyin)")
		}
	}

	if p.authMode == "plain" && p.username != "" {
		auth := smtp.PlainAuth("", p.username, p.password, p.host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP kimlik doğrulama hatası: %w", err)
		}
	}

	if err := client.Mail(p.from); err != nil {
		return fmt.Errorf("MAIL FROM hatası: %w", err)
	}
	for _, to := range p.recipients {
		if err := client.Rcpt(to); err != nil {
			return fmt.Errorf("RCPT TO (%s) hatası: %w", to, err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("DATA hatası: %w", err)
	}
	if _, err := w.Write([]byte(message)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func (n *Notifier) sendWebhookDynamic(alert models.Alert, event models.Event) error {
	url := n.setting("webhook_url")
	if url == "" {
		return fmt.Errorf("webhook_url tanımlı değil")
	}
	method := strings.ToUpper(n.setting("webhook_method"))
	if method == "" {
		method = http.MethodPost
	}

	payload := map[string]any{
		"type":      "dlp_alert",
		"timestamp": time.Now().UTC(),
		"alert":     alert,
		"event":     event,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for _, header := range strings.Split(n.setting("webhook_headers"), "\n") {
		header = strings.TrimSpace(header)
		if header == "" {
			continue
		}
		parts := strings.SplitN(header, ":", 2)
		if len(parts) != 2 {
			continue
		}
		req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
	}

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook beklenmeyen durum: %d", resp.StatusCode)
	}
	return nil
}

func (n *Notifier) TestWebhook() error {
	return n.sendWebhookDynamic(
		models.Alert{ID: "test-alert", Severity: "info"},
		models.Event{ID: "test-event", Type: "webhook_test", AgentID: "test"},
	)
}

func (n *Notifier) setting(key string) string {
	if n.db == nil {
		return ""
	}
	var s models.AppSetting
	if err := n.db.Where("key = ?", key).First(&s).Error; err != nil {
		return ""
	}
	// Şifreli sırları (örn. smtp_password) çöz; düz metin değerler değişmeden döner.
	return secret.DecryptSecret(s.Value)
}

func (n *Notifier) settingBool(key string) bool {
	switch n.setting(key) {
	case "true", "1", "on", "yes":
		return true
	default:
		return false
	}
}

func splitAndTrim(s string) []string {
	var out []string

	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';'
	}) {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// Başlık değerleri ajan kaynaklı veri (hostname, kullanıcı, kural adı...)
// içerebilir: CR/LF ve diğer kontrol karakterleri başlık enjeksiyonuna
// (örn. "x\r\nBcc: a@b") yol açar. Hepsi boşluğa çevrilir, uzunluk sınırlanır.
const (
	maxHeaderLen = 200
	maxSyslogLen = 1024
)

func stripControl(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return strings.TrimSpace(s)
}

// encodeSubject konuyu temizleyip RFC 2047 ile kodlar (ASCII ise olduğu gibi).
func encodeSubject(s string) string {
	return mime.QEncoding.Encode("utf-8", stripControl(s, maxHeaderLen))
}

// parseRecipients adresleri net/mail ile doğrular ve yalnızca çıplak adresi döner.
func parseRecipients(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, r := range in {
		a, err := mail.ParseAddress(strings.TrimSpace(r))
		if err != nil {
			return nil, fmt.Errorf("geçersiz alıcı adresi: %q", stripControl(r, 80))
		}
		out = append(out, a.Address)
	}
	return out, nil
}

// syslogAlertMsg RFC 5424 satır sonu enjeksiyonuna karşı ajan verisini temizler.
func syslogAlertMsg(alert models.Alert, event models.Event) string {
	return stripControl(fmt.Sprintf("DLP ALARM [%s] AgentID=%s Type=%s",
		alert.Severity, event.AgentID, event.Type), maxSyslogLen)
}

// buildMIMEMessage gövde düz metindir (text/plain), bu yüzden HTML-escape
// gerekmez; ajan verisi yalnızca başlıklarda tehlikelidir.
func buildMIMEMessage(from string, recipients []string, subject, body string) string {
	return strings.Join([]string{
		"From: " + stripControl(from, maxHeaderLen),
		"To: " + stripControl(strings.Join(recipients, ", "), 1000),
		"Subject: " + encodeSubject(subject),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		body,
	}, "\r\n")
}

func BuildAlertBody(alert models.Alert, event models.Event) string {
	return buildAlertBody(alert, event)
}

func buildAlertBody(alert models.Alert, event models.Event) string {
	var sb strings.Builder
	sb.WriteString("LinuxDLP Veri Sızıntısı Önleme — Alarm Bildirimi\r\n")
	sb.WriteString("================================================\r\n\r\n")
	sb.WriteString(fmt.Sprintf("Önem Derecesi : %s\r\n", strings.ToUpper(alert.Severity)))
	sb.WriteString(fmt.Sprintf("Olay Türü     : %s\r\n", event.Type))
	sb.WriteString(fmt.Sprintf("Ajan ID       : %s\r\n", event.AgentID))
	sb.WriteString(fmt.Sprintf("Zaman         : %s\r\n", event.Timestamp.Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("Olay ID       : %s\r\n", event.ID))
	if len(event.Details) > 0 {
		sb.WriteString("\r\nDetaylar:\r\n")
		sb.WriteString(string(event.Details))
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\nBu otomatik bir bildirimdir. LinuxDLP yönetim paneline giriş yaparak alarmı inceleyebilirsiniz.\r\n")
	return sb.String()
}

const (
	DefaultAlertSubjectTemplate = "[LinuxDLP] {{severity}} alarm — {{type_label}} ({{hostname}})"

	DefaultAlertBodyTemplate = `LinuxDLP Veri Sızıntısı Önleme — Otomatik Alarm Bildirimi
========================================================

Önem Derecesi : {{severity}}
Olay Türü     : {{type_label}}
İstemci       : {{hostname}}
Kullanıcı     : {{user}}
Zaman         : {{timestamp}}

Komut         : {{cmdline}}
Tespit Edilen : {{match_types}}
Değer         : {{matched_value}}
Kural         : {{rule_description}}
Dosya/Kaynak  : {{path}}
Uygulanan     : {{action}}

Olay ID       : {{event_id}}
Ajan ID       : {{agent_id}}

Bu otomatik bir bildirimdir. Detaylar için LinuxDLP yönetim paneline giriş yapın.`
)

var eventTypeLabels = map[string]string{
	"file_transfer":       "Dosya Aktarımı",
	"file_access":         "Dosya Erişimi",
	"usb_transfer":        "USB Aktarımı",
	"usb_connect":         "USB Bağlantısı",
	"network_upload":      "Ağ Yüklemesi",
	"clipboard_sensitive": "Pano Hassas Veri",
	"ocr_sensitive_data":  "OCR Hassas Veri",
	"email_sensitive":     "E-posta Hassas Veri",
	"print_sensitive":     "Yazdırma Hassas Veri",
	"screenshot_attempt":  "Ekran Görüntüsü",
	"risky_process":       "Riskli Uygulama",
	"command_executed":    "Komut Çalıştırıldı",
	"file_quarantined":    "Dosya Karantinaya Alındı",
	"agent_audit_anomaly": "Ajan Denetim Anomalisi",
}

func alertTemplateVars(alert models.Alert, event models.Event) map[string]string {
	details := map[string]string{}
	if len(event.Details) > 0 {
		_ = json.Unmarshal(event.Details, &details)
	}
	get := func(k string) string {
		if v, ok := details[k]; ok {
			return v
		}
		return "-"
	}
	label := eventTypeLabels[event.Type]
	if label == "" {
		label = event.Type
	}
	// Komut alarmlarında kullanıcı: sudo/su altında efektif kullanıcı (örn.
	// root) ile oturumu açan asıl kullanıcı farklıysa ikisi birlikte gösterilir.
	userVal := get("user")
	if lu := details["login_user"]; lu != "" && lu != details["user"] {
		userVal = details["user"] + " (oturum: " + lu + ")"
	}
	return map[string]string{
		"severity":         strings.ToUpper(alert.Severity),
		"type":             event.Type,
		"type_label":       label,
		"agent_id":         event.AgentID,
		"hostname":         get("hostname"),
		"timestamp":        event.Timestamp.Format("2006-01-02 15:04:05 MST"),
		"event_id":         event.ID,
		"match_types":      get("match_types"),
		"matched_value":    get("matched_value"),
		"rule_description": get("rule_description"),
		"path":             get("path"),
		"action":           get("action_taken"),
		"user":             userVal,
		"login_user":       get("login_user"),
		"command":          get("command"),
		"cmdline":          get("cmdline"),
		"details":          string(event.Details),
	}
}

func renderTemplate(tmpl string, vars map[string]string) string {
	out := tmpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
}

func (n *Notifier) Close() {
	if n.syslog != nil {
		n.syslog.Close()
	}
}
