package monitor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type OCRScanner struct {
	engine   *policy.Engine
	reporter *reporter.Reporter
	lang     string
	tmpDir   string
}

func NewOCRScanner(eng *policy.Engine, rep *reporter.Reporter) *OCRScanner {
	return &OCRScanner{
		engine:   eng,
		reporter: rep,
		lang:     "tur+eng",
		tmpDir:   os.TempDir(),
	}
}

func (s *OCRScanner) IsAvailable() bool {
	_, err := exec.LookPath("tesseract")
	return err == nil
}

func (s *OCRScanner) ScanFile(filePath string, context map[string]string) error {
	if !s.IsAvailable() {
		return fmt.Errorf("tesseract-ocr kurulu değil")
	}

	text, err := s.extractText(filePath)
	if err != nil {
		return fmt.Errorf("OCR hatası (%s): %w", filePath, err)
	}

	if text == "" {
		return nil
	}

	return s.analyzeText(text, filePath, context)
}

func (s *OCRScanner) ScanPrintJob(jobFilePath string, jobMeta map[string]string) {
	if !s.IsAvailable() {
		log.Debug().Msg("OCR devre dışı: tesseract-ocr bulunamadı")
		return
	}

	pdfPath, converted, err := s.ensurePDF(jobFilePath)
	if err != nil {
		log.Warn().Err(err).Str("file", jobFilePath).Msg("OCR için PDF dönüşümü başarısız")
		return
	}
	if converted {
		defer os.Remove(pdfPath)
	}

	if err := s.ScanFile(pdfPath, jobMeta); err != nil {
		log.Warn().Err(err).Str("file", jobFilePath).Msg("baskı işi OCR taraması başarısız")
	}
}

func (s *OCRScanner) extractText(filePath string) (string, error) {
	outBase := filepath.Join(s.tmpDir, fmt.Sprintf("dlp-ocr-%d", time.Now().UnixNano()))
	outFile := outBase + ".txt"
	defer os.Remove(outFile)

	cmd := exec.Command("tesseract",
		filePath,
		outBase,
		"-l", s.lang,
		"txt",
		"--psm", "3",
	)

	cmd.Stderr = nil

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("tesseract çalıştırma hatası: %w", err)
	}

	data, err := os.ReadFile(outFile)
	if err != nil {
		return "", nil
	}
	return string(data), nil
}

// maxOCRRuleTextBytes: politika kurallarının değerlendirdiği OCR metni üst sınırı.
const maxOCRRuleTextBytes = 1 << 20

func (s *OCRScanner) analyzeText(text, sourcePath string, context map[string]string) error {
	matches := ScanText(text)
	if len(matches) == 0 {
		return nil
	}

	details := map[string]string{
		"source":      sourcePath,
		"match_count": fmt.Sprintf("%d", len(matches)),
	}
	for k, v := range context {
		details[k] = v
	}

	types := make([]string, 0, len(matches))
	for _, m := range matches {
		types = append(types, m.Type)

		if _, ok := details["matched_value"]; !ok {
			details["matched_value"] = m.Value
		}
	}
	details["match_types"] = strings.Join(uniqueStrings(types), ",")

	action, _, rule := s.engine.Evaluate(apitypes.EventFileTransfer, text[:min(len(text), maxOCRRuleTextBytes)])
	enrichPolicyDetails(details, rule, action)
	notifyIfNeeded(action, rule, details)

	severity := apitypes.SeverityCritical
	log.Warn().
		Str("source", sourcePath).
		Str("types", details["match_types"]).
		Msg("OCR: hassas veri tespit edildi")

	s.reporter.Send(apitypes.Event{
		Type:      "ocr_sensitive_data",
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
	return nil
}

func (s *OCRScanner) ensurePDF(filePath string) (string, bool, error) {
	ext := strings.ToLower(filepath.Ext(filePath))
	if ext == ".pdf" || ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".tiff" {
		return filePath, false, nil
	}

	if _, err := exec.LookPath("gs"); err != nil {
		return filePath, false, nil
	}

	outPath := filepath.Join(s.tmpDir, fmt.Sprintf("dlp-print-%d.pdf", time.Now().UnixNano()))
	cmd := exec.Command("gs",
		"-dBATCH", "-dNOPAUSE", "-dSAFER",
		"-sDEVICE=pdfwrite",
		"-sOutputFile="+outPath,
		filePath,
	)
	if err := cmd.Run(); err != nil {
		return filePath, false, fmt.Errorf("gs PDF dönüşümü başarısız: %w", err)
	}
	return outPath, true, nil
}

func uniqueStrings(s []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
