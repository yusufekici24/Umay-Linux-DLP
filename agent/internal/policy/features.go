package policy

import (
	"encoding/json"
	"os"
	"sync"
)

type FeatureFlags struct {
	mu          sync.RWMutex
	f           flagSet
	persistPath string
}

type flagSet struct {
	FileMonitoring      bool `json:"file_monitoring"`
	USBMonitoring       bool `json:"usb_monitoring"`
	NetworkMonitoring   bool `json:"network_monitoring"`
	CUPSMonitoring      bool `json:"cups_monitoring"`
	ClipboardMonitoring bool `json:"clipboard_monitoring"`
	OCREnabled          bool `json:"ocr_enabled"`
	ScreenshotDetection bool `json:"screenshot_detection"`
	EmailMonitoring     bool `json:"email_monitoring"`
	ProcessMonitoring   bool `json:"process_monitoring"`
	Fingerprinting      bool `json:"fingerprinting"`
	// CommandAuditing terminalde çalıştırılan hassas komutların (hesap/yetki,
	// veri sızdırma, sistem/kalıcılık) loglanmasını açar/kapatır. Sunucudan
	// (USB izleme gibi) kapatılınca ajan komutları loglamayı durdurur — örn.
	// toplu güncelleme saatlerinde aşırı log üretimini engellemek için.
	CommandAuditing bool `json:"command_auditing"`
}

func DefaultFeatureFlags() *FeatureFlags {
	return &FeatureFlags{
		f: flagSet{
			FileMonitoring:      true,
			USBMonitoring:       true,
			NetworkMonitoring:   true,
			CUPSMonitoring:      true,
			ClipboardMonitoring: true,
			OCREnabled:          true,
			ScreenshotDetection: true,
			EmailMonitoring:     true,
			ProcessMonitoring:   true,
			Fingerprinting:      false,
			CommandAuditing:     true,
		},
	}
}

// SetPersistPath bayrakların diske yazılacağı yolu ayarlar ve varsa son bilinen
// ayarı yükler. Böylece ajan yeniden başladığında ve sunucuya henüz
// ulaşamadığında "son bilinen ayarı geçerli sayar" (derleme varsayılanına
// dönmez). İlk çalıştırmada dosya yoksa varsayılanlar kalır.
func (ff *FeatureFlags) SetPersistPath(path string) {
	ff.mu.Lock()
	defer ff.mu.Unlock()
	ff.persistPath = path
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &ff.f) // MERGE: yalnızca dosyadaki anahtarlar
	}
}

// save bayrakları diske yazar. Çağıran ff.mu'yu tutuyor olmalıdır.
func (ff *FeatureFlags) save() {
	if ff.persistPath == "" {
		return
	}
	if data, err := json.Marshal(ff.f); err == nil {
		_ = os.WriteFile(ff.persistPath, data, 0o600)
	}
}

// Update sunucudan gelen bayrak güncellemesini uygular ve diske kalıcılaştırır.
// Mevcut değerlerin üzerine MERGE edilir (sıfırdan değil): payload'da bulunmayan
// bir bayrak eski değerini korur. Böylece sunucu yeni bir bayrağı (örn.
// command_auditing) göndermese bile o özellik yanlışlıkla kapanmaz.
func (ff *FeatureFlags) Update(payload []byte) error {
	ff.mu.Lock()
	defer ff.mu.Unlock()
	merged := ff.f
	if err := json.Unmarshal(payload, &merged); err != nil {
		return err
	}
	ff.f = merged
	ff.save()
	return nil
}

func (ff *FeatureFlags) FileMonitoring() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.FileMonitoring
}
func (ff *FeatureFlags) USBMonitoring() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.USBMonitoring
}
func (ff *FeatureFlags) NetworkMonitoring() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.NetworkMonitoring
}
func (ff *FeatureFlags) CUPSMonitoring() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.CUPSMonitoring
}
func (ff *FeatureFlags) ClipboardMonitoring() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.ClipboardMonitoring
}
func (ff *FeatureFlags) OCREnabled() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.OCREnabled
}
func (ff *FeatureFlags) ScreenshotDetection() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.ScreenshotDetection
}
func (ff *FeatureFlags) EmailMonitoring() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.EmailMonitoring
}
func (ff *FeatureFlags) ProcessMonitoring() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.ProcessMonitoring
}
func (ff *FeatureFlags) Fingerprinting() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.Fingerprinting
}
func (ff *FeatureFlags) CommandAuditing() bool {
	ff.mu.RLock()
	defer ff.mu.RUnlock()
	return ff.f.CommandAuditing
}
