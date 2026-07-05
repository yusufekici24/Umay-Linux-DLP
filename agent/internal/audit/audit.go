package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

type Entry struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
	// Details kasıtlı olarak map[string]string'tir (any DEĞİL). Hash zincirinin
	// doğrulanabilmesi, Details'in deterministik biçimde yeniden serileştirilebilmesine
	// bağlıdır: string→string haritası JSON'da daima sıralı anahtarlarla ve string
	// değerlerle yazılır, böylece yazım ile doğrulama bayt-aynı çıktı üretir.
	// any olsaydı sayılar float64'e dönüşür, round-trip sapardı ve doğrulama
	// yanlış-pozitif verirdi.
	Details  map[string]string `json:"details,omitempty"`
	PrevHash string            `json:"prev_hash"`
	Hash     string            `json:"hash"`
}

type Logger struct {
	mu       sync.Mutex
	file     *os.File
	seq      uint64
	lastHash string
}

func New(logPath string) (*Logger, error) {
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("audit log dosyası açılamadı: %w", err)
	}
	l := &Logger{file: f}
	// Zincir durumunu mevcut günlükten geri yükle. Bu yapılmazsa her yeniden
	// başlatmada seq 1'e döner ve prev_hash boşalır; bu hem Verify()'ı restart
	// sınırında yanlış-pozitif yapar hem de sunucu tarafı anchoring'i (audit_head
	// seq gerilemesi) her restart'ta alarma sokar — saldırganın günlüğü budamasını
	// meşru bir restart'tan ayırt edilemez hale getirir.
	if seq, hash, lerr := lastEntry(logPath); lerr != nil {
		log.Warn().Err(lerr).Msg("audit log zincir durumu geri yüklenemedi, sıfırdan başlanıyor")
	} else {
		l.seq = seq
		l.lastHash = hash
	}
	return l, nil
}

// lastEntry mevcut günlüğün son geçerli kaydının seq ve hash'ini döner. Dosya
// yoksa veya boşsa (0, "", nil) döner.
func lastEntry(logPath string) (uint64, string, error) {
	data, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, "", nil
		}
		return 0, "", err
	}
	lines := splitLines(data)
	for i := len(lines) - 1; i >= 0; i-- {
		if len(lines[i]) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(lines[i], &e); err != nil {
			return 0, "", fmt.Errorf("son kayıt ayrıştırılamadı: %w", err)
		}
		return e.Seq, e.Hash, nil
	}
	return 0, "", nil
}

func (l *Logger) Info(message string, details map[string]string) {
	l.write("INFO", message, details)
}

func (l *Logger) Warn(message string, details map[string]string) {
	l.write("WARN", message, details)
}

func (l *Logger) Critical(message string, details map[string]string) {
	l.write("CRITICAL", message, details)
}

func (l *Logger) write(level, message string, details map[string]string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	entry := Entry{
		Seq:       l.seq,
		Timestamp: time.Now().UTC(),
		Level:     level,
		Message:   message,
		Details:   details,
		PrevHash:  l.lastHash,
	}

	entry.Hash = computeHash(entry)
	l.lastHash = entry.Hash

	data, err := json.Marshal(entry)
	if err != nil {
		log.Error().Err(err).Msg("audit log serialize hatası")
		return
	}

	if _, err := l.file.Write(append(data, '\n')); err != nil {
		log.Error().Err(err).Msg("audit log yazma hatası")
	}
}

func (l *Logger) Close() error {
	return l.file.Close()
}

// computeHash entry'nin zincir hash'ini üretir. Details DAHİL edilir; aksi
// halde detay alanı zincir bozulmadan değiştirilebilirdi. Details tipi
// map[string]string olduğundan JSON serileştirmesi belirlenimcidir (anahtarlar
// sıralanır, değerler string); doğrulamada ayrıştırılıp yeniden serileştirilse
// de aynı baytları üretir (bkz. Entry.Details yorumu).
func computeHash(e Entry) string {
	detailsJSON, _ := json.Marshal(e.Details)
	detailsSum := sha256.Sum256(detailsJSON)
	hashInput := fmt.Sprintf("%d|%s|%s|%s|%x|%s",
		e.Seq, e.Timestamp.Format(time.RFC3339Nano),
		e.Level, e.Message, detailsSum, e.PrevHash)
	sum := sha256.Sum256([]byte(hashInput))
	return fmt.Sprintf("%x", sum)
}

// Head son yazılan kaydın sıra numarası ve hash'ini döner. Sunucuya periyodik
// olarak gönderilip (anchoring) yerel günlüğün budanması veya yeniden
// yazılması sunucu tarafında tespit edilebilir: seq geriye gitmemeli ve belirli
// bir seq için hash değişmemelidir.
func (l *Logger) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.lastHash
}

func Verify(logPath string) ([]uint64, error) {
	data, err := os.ReadFile(logPath)
	if err != nil {
		return nil, err
	}

	lines := splitLines(data)
	var invalid []uint64
	prevHash := ""

	for i, line := range lines {
		if len(line) == 0 {
			continue
		}
		var entry Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			invalid = append(invalid, uint64(i+1))
			continue
		}

		if entry.PrevHash != prevHash {
			invalid = append(invalid, entry.Seq)
		}

		if entry.Hash != computeHash(entry) {
			invalid = append(invalid, entry.Seq)
		}

		prevHash = entry.Hash
	}
	return invalid, nil
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, data[start:i])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}
