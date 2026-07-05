package monitor

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

const (
	cupsLogPath  = "/var/log/cups/page_log"
	cupsAccess   = "/var/log/cups/access_log"
	cupsSpoolDir = "/var/spool/cups"
)

var pageLogPattern = regexp.MustCompile(
	`^(\S+)\s+(\S+)\s+(\d+)\s+\[([^\]]+)\]\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)`,
)

type CUPSMonitor struct {
	engine   *policy.Engine
	reporter *reporter.Reporter
	ocr      *OCRScanner
	stopCh   chan struct{}

	pageLogOffset   int64
	accessLogOffset int64
}

func NewCUPSMonitor(eng *policy.Engine, rep *reporter.Reporter) *CUPSMonitor {
	return &CUPSMonitor{
		engine:   eng,
		reporter: rep,
		stopCh:   make(chan struct{}),
	}
}

func NewCUPSMonitorWithOCR(eng *policy.Engine, rep *reporter.Reporter, ocr *OCRScanner) *CUPSMonitor {
	return &CUPSMonitor{
		engine:   eng,
		reporter: rep,
		ocr:      ocr,
		stopCh:   make(chan struct{}),
	}
}

func (m *CUPSMonitor) Start() {

	m.pageLogOffset = currentFileSize(cupsLogPath)
	m.accessLogOffset = currentFileSize(cupsAccess)

	go m.watchLoop()
	log.Info().Msg("CUPS yazıcı izleme başlatıldı")
}

func (m *CUPSMonitor) Stop() {
	close(m.stopCh)
}

func (m *CUPSMonitor) watchLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.checkPageLog()
			m.checkSpoolDir()
		}
	}
}

func (m *CUPSMonitor) checkPageLog() {
	f, err := os.Open(cupsLogPath)
	if err != nil {
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return
	}

	if fi.Size() < m.pageLogOffset {
		m.pageLogOffset = 0
	}

	f.Seek(m.pageLogOffset, 0)
	scanner := bufio.NewScanner(f)

	for scanner.Scan() {
		line := scanner.Text()
		m.pageLogOffset += int64(len(line)) + 1
		m.parsePrintJob(line)
	}
}

func (m *CUPSMonitor) parsePrintJob(line string) {
	matches := pageLogPattern.FindStringSubmatch(line)
	if matches == nil {
		return
	}

	printer := matches[1]
	user := matches[2]
	jobID := matches[3]
	totalPages := matches[5]

	details := map[string]string{
		"printer":     printer,
		"user":        user,
		"job_id":      jobID,
		"total_pages": totalPages,
		"source":      "cups_page_log",
	}

	content := user + " " + printer
	action, _, rule := m.engine.Evaluate(apitypes.EventFileTransfer, content)
	if rule == nil {
		return
	}
	enrichPolicyDetails(details, rule, action)
	notifyIfNeeded(action, rule, details)

	severity := apitypes.SeverityInfo
	if action == apitypes.ActionAlert {
		severity = apitypes.SeverityWarning
	} else if action == apitypes.ActionBlock {
		severity = apitypes.SeverityCritical
	}

	log.Debug().Str("user", user).Str("printer", printer).Str("job", jobID).Msg("yazdırma işi tespit edildi")

	m.reporter.Send(apitypes.Event{
		Type:      "print_job",
		Severity:  severity,
		Details:   details,
		Timestamp: time.Now().UTC(),
	})
}

func (m *CUPSMonitor) checkSpoolDir() {
	entries, err := os.ReadDir(cupsSpoolDir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()

		if !strings.HasPrefix(name, "c") {
			continue
		}

		path := filepath.Join(cupsSpoolDir, name)
		m.analyzeSpoolControl(path)
	}
}

func (m *CUPSMonitor) scanSpoolData(jobID string, meta map[string]string) {
	if m.ocr == nil {
		return
	}
	dataFile := filepath.Join(cupsSpoolDir, "d"+jobID+"-001")
	if _, err := os.Stat(dataFile); err != nil {
		return
	}
	m.ocr.ScanPrintJob(dataFile, meta)
}

func (m *CUPSMonitor) analyzeSpoolControl(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	details := map[string]string{"spool_file": path}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "job-name ") {
			details["document_name"] = strings.TrimPrefix(line, "job-name ")
		}
		if strings.HasPrefix(line, "job-originating-user-name ") {
			details["user"] = strings.TrimPrefix(line, "job-originating-user-name ")
		}
		if strings.HasPrefix(line, "printer-uri ") {
			details["printer_uri"] = strings.TrimPrefix(line, "printer-uri ")
		}
	}

	if docName, ok := details["document_name"]; ok {

		action, _, rule := m.engine.Evaluate(apitypes.EventFileTransfer, docName)
		if rule == nil {
			return
		}
		enrichPolicyDetails(details, rule, action)
		notifyIfNeeded(action, rule, details)
		m.reporter.Send(apitypes.Event{
			Type:      "print_sensitive",
			Severity:  apitypes.SeverityCritical,
			Details:   details,
			Timestamp: time.Now().UTC(),
		})
	}
}

func currentFileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}
