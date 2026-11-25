package apitypes

import "time"

type EventType string

const (
	EventFileAccess    EventType = "file_access"
	EventFileTransfer  EventType = "file_transfer"
	EventUSBConnect    EventType = "usb_connect"
	EventUSBTransfer   EventType = "usb_transfer"
	EventNetworkUpload EventType = "network_upload"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

type Action string

const (
	ActionLog     Action = "log"
	ActionAlert   Action = "alert"
	ActionBlock   Action = "block"
	ActionNotify  Action = "notify"
	ActionJustify Action = "justify"
)

type PolicyMode string

const (
	PolicyModeDisabled PolicyMode = "disabled"
	PolicyModeLogOnly  PolicyMode = "log_only"
	PolicyModeNotify   PolicyMode = "notify"
	PolicyModeEnforce  PolicyMode = "enforce"
)

type FeatureFlagsUpdate struct {
	Type  string          `json:"type"`
	Flags map[string]bool `json:"flags"`
}

type AgentCommandType string

const (
	CmdRestart AgentCommandType = "restart"

	CmdReloadConfig AgentCommandType = "reload_config"

	CmdUpdate AgentCommandType = "update"

	CmdShutdown AgentCommandType = "shutdown"

	CmdReportHealth AgentCommandType = "report_health"

	// Karantina yönetimi (panel → ajan). Target alanı stored (karantina id).
	CmdQuarantineList    AgentCommandType = "quarantine_list"
	CmdQuarantineRestore AgentCommandType = "quarantine_restore"
	CmdQuarantineDelete  AgentCommandType = "quarantine_delete"
)

type AgentCommand struct {
	Type    string           `json:"type"`
	Command AgentCommandType `json:"command"`

	DownloadURL string `json:"download_url,omitempty"`
	ExpectedSHA string `json:"expected_sha256,omitempty"`
	TargetVer   string `json:"target_version,omitempty"`

	// CommandID her komut için benzersiz olmalı; ajan replay (tekrar gönderim)
	// tespiti için bunu kullanır. Boş bırakılırsa replay koruması zayıflar.
	CommandID string `json:"command_id,omitempty"`

	// IssuedAt komutun sunucuda üretildiği an (UTC). Ajan tazelik penceresi
	// dışındaki komutları reddeder — yakalanıp sonradan tekrar oynatılan
	// komutlara karşı koruma sağlar. Yüksek etkili komutlarda (update) zorunlu.
	IssuedAt time.Time `json:"issued_at,omitempty"`

	// Signature: indirilecek binary'nin manifest'inin offline release anahtarıyla
	// üretilmiş Ed25519 imzası (base64). Yalnızca update komutunda kullanılır.
	Signature string `json:"signature,omitempty"`

	// AgentID hedef ajan; CtrlSig sunucu kontrol anahtarıyla (Ed25519) üretilmiş
	// komut imzasıdır (O12). Ajan sabitlenmiş anahtarla doğrulamadan uygulamaz.
	AgentID string `json:"agent_id,omitempty"`
	CtrlSig string `json:"ctrl_sig,omitempty"`

	// Target: komuta özel hedef. Karantina komutlarında stored (karantina id).
	Target string `json:"target,omitempty"`
}

type AgentCommandResult struct {
	CommandID string `json:"command_id"`
	Command   string `json:"command"`
	Success   bool   `json:"success"`
	Message   string `json:"message,omitempty"`
}

// FingerprintEntry sunucudan senkronize edilen korunan doküman parmak izi.
// ChunkHashes bulanık (kısmi) eşleme için içerik-tanımlı parça hash'leridir.
type FingerprintEntry struct {
	Hash        string   `json:"hash"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	ChunkHashes []string `json:"chunk_hashes,omitempty"`
}

type FingerprintSyncUpdate struct {
	Type    string             `json:"type"`
	Entries []FingerprintEntry `json:"entries"`
}

type RegisterRequest struct {
	Hostname     string `json:"hostname"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
	HardwareID   string `json:"hardware_id"`
}

type RegisterResponse struct {
	AgentID string `json:"agent_id"`
}

type AgentSystemStats struct {
	CPUUsagePct   float64 `json:"cpu_usage_pct"`
	MemTotalMB    int64   `json:"mem_total_mb"`
	MemUsedMB     int64   `json:"mem_used_mb"`
	MemFreeMB     int64   `json:"mem_free_mb"`
	DiskTotalMB   int64   `json:"disk_total_mb"`
	DiskFreeMB    int64   `json:"disk_free_mb"`
	LoadAvg1m     float64 `json:"load_avg_1m"`
	LoadAvg5m     float64 `json:"load_avg_5m"`
	LoadAvg15m    float64 `json:"load_avg_15m"`
	UptimeSeconds int64   `json:"uptime_seconds"`
}

type AgentReporterStats struct {
	SentTotal    int64 `json:"sent_total"`
	EventsQueued int   `json:"events_queued"`
	BufferSizeMB int64 `json:"buffer_size_mb"`
	Online       bool  `json:"online"`
}

type AgentPolicyStats struct {
	Version         int `json:"version"`
	RulesCount      int `json:"rules_count"`
	ExclusionsCount int `json:"exclusions_count"`
}

// AuditHeadInfo yerel audit günlüğünün hash-zincir başını taşır. Heartbeat ile
// sunucuya gönderilir (anchoring); sunucu seq'in geriye gitmediğini ve belirli
// bir seq için hash'in değişmediğini doğrulayarak yerel günlük budaması/yeniden
// yazımını tespit edebilir.
type AuditHeadInfo struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

type AgentHealthData struct {
	Status        string             `json:"status"`
	Version       string             `json:"version"`
	UptimeSeconds int64              `json:"uptime_seconds"`
	System        AgentSystemStats   `json:"system"`
	Monitors      map[string]string  `json:"monitors"`
	Reporter      AgentReporterStats `json:"reporter"`
	Policy        AgentPolicyStats   `json:"policy"`
	OCRAvailable  bool               `json:"ocr_available"`
	AuditHead     AuditHeadInfo      `json:"audit_head"`
	CheckedAt     time.Time          `json:"checked_at"`
}

type HeartbeatRequest struct {
	AgentID string          `json:"agent_id"`
	Status  string          `json:"status"`
	Health  AgentHealthData `json:"health"`
}

type Event struct {
	ID        string            `json:"id"`
	AgentID   string            `json:"agent_id"`
	Type      EventType         `json:"type"`
	Severity  Severity          `json:"severity"`
	Details   map[string]string `json:"details"`
	Timestamp time.Time         `json:"timestamp"`
}

type EventBatch struct {
	AgentID string  `json:"agent_id"`
	Events  []Event `json:"events"`
}

type PolicyRule struct {
	ID          string    `json:"id"`
	Type        EventType `json:"type"`
	Pattern     string    `json:"pattern"`
	Action      Action    `json:"action"`
	Description string    `json:"description,omitempty"`
	Category    string    `json:"category,omitempty"`
	Tags        []string  `json:"tags,omitempty"`
}

type PolicyExclusion struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type Policy struct {
	Version    int               `json:"version"`
	Rules      []PolicyRule      `json:"rules"`
	Exclusions []PolicyExclusion `json:"exclusions"`
	UpdatedAt  time.Time         `json:"updated_at"`

	MaskSensitiveData *bool `json:"mask_sensitive_data,omitempty"`

	// FeatureFlags sunucudaki güncel izleme bayrakları (usb_monitoring,
	// command_auditing, ...). Ajan her policy fetch'inde uygular; sunucu
	// göndermezse (eski sürüm) nil olur ve mevcut/son bilinen ayar korunur.
	FeatureFlags map[string]bool `json:"feature_flags,omitempty"`

	// Fingerprints korunan doküman parmak izleri. nil → sunucu göndermedi,
	// ajandaki mevcut veritabanı korunur; boş dizi → tümü silindi.
	Fingerprints []FingerprintEntry `json:"fingerprints,omitempty"`

	// USBControl USB aygıt denetimi (Faz 2). nil → mod "off".
	USBControl *USBControl `json:"usb_control,omitempty"`
}

// USBControl modları.
const (
	USBModeOff              = "off"
	USBModeAudit            = "audit"
	USBModeBlockUnlisted    = "block_unlisted"
	USBModeReadonlyUnlisted = "readonly_unlisted"
)

// USBControl USB depolama aygıtı izin listesi ve yazma engeli ayarları.
type USBControl struct {
	Mode      string          `json:"mode"`
	Allowlist []USBAllowEntry `json:"allowlist,omitempty"`
	// USBWrite "block": tüm çıkarılabilir USB ortamlarına yazma amaçlı açmalar
	// fanotify ile reddedilir (içerik-bağımsız). "" / "allow": genel engel yok.
	USBWrite string `json:"usb_write,omitempty"`
	// FanotifyFail izin olayı zaman aşımında karar: "open" (varsayılan, izin ver)
	// veya "closed" (reddet).
	FanotifyFail      string `json:"fanotify_fail,omitempty"`
	FanotifyTimeoutMs int    `json:"fanotify_timeout_ms,omitempty"`
}

// USBAllowEntry izin listesi satırı: VIDPID "vid:pid" (hex, büyük/küçük harf
// duyarsız); Serial doluysa tam eşleşme (glob yok, büyük/küçük harf duyarlı).
type USBAllowEntry struct {
	VIDPID string `json:"vid_pid"`
	Serial string `json:"serial,omitempty"`
}

type PolicyUpdate struct {
	Type   string `json:"type"`
	Policy Policy `json:"policy"`
}

type APIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
