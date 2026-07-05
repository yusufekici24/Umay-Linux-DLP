package monitor

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/linuxdlp/agent/internal/policy"
	"github.com/linuxdlp/agent/internal/reporter"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type EmailMonitor struct {
	engine   *policy.Engine
	reporter *reporter.Reporter
	stopCh   chan struct{}

	mailDirs     []string
	watchedFiles map[string]int64
}

func NewEmailMonitor(eng *policy.Engine, rep *reporter.Reporter) *EmailMonitor {
	return &EmailMonitor{
		engine:   eng,
		reporter: rep,
		stopCh:   make(chan struct{}),
		mailDirs: []string{
			"/var/spool/mail",
			"/var/mail",
			"/var/spool/postfix/maildrop",
			"/var/spool/exim4/input",
		},
		watchedFiles: make(map[string]int64),
	}
}

func (m *EmailMonitor) Start() {

	m.indexFiles()
	go m.watchLoop()
	log.Info().Msg("e-posta izleme başlatıldı")
}

func (m *EmailMonitor) Stop() {
	close(m.stopCh)
}

func (m *EmailMonitor) watchLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.checkMailDirs()
			m.checkThunderbirdSent()
			m.checkSMTPProcesses()
		}
	}
}

func (m *EmailMonitor) indexFiles() {
	for _, dir := range m.mailDirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			path := filepath.Join(dir, e.Name())
			if fi, err := os.Stat(path); err == nil {
				m.watchedFiles[path] = fi.Size()
			}
		}
	}
}

func (m *EmailMonitor) checkMailDirs() {
	for _, dir := range m.mailDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			fi, err := os.Stat(path)
			if err != nil {
				continue
			}

			prevSize, known := m.watchedFiles[path]
			if !known {
				m.watchedFiles[path] = fi.Size()
				continue
			}

			if fi.Size() > prevSize {

				m.watchedFiles[path] = fi.Size()
				m.analyzeMailFile(path, entry.Name(), fi.Size()-prevSize)
			}
		}
	}
}

func (m *EmailMonitor) analyzeMailFile(path, filename string, newBytes int64) {

	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	fi, _ := f.Stat()
	offset := fi.Size() - newBytes
	if offset < 0 {
		offset = 0
	}
	f.Seek(offset, 0)

	scanner := bufio.NewScanner(f)
	var headers []string
	var body strings.Builder
	inHeader := true

	for scanner.Scan() {
		line := scanner.Text()
		if inHeader {
			if line == "" {
				inHeader = false
				continue
			}
			headers = append(headers, line)
		} else {
			body.WriteString(line + "\n")
			if body.Len() > 10*1024 {
				break
			}
		}
	}

	details := map[string]string{
		"source":    path,
		"mail_user": filename,
	}
	for _, h := range headers {
		lower := strings.ToLower(h)
		if strings.HasPrefix(lower, "from:") {
			details["from"] = strings.TrimSpace(h[5:])
		} else if strings.HasPrefix(lower, "to:") {
			details["to"] = strings.TrimSpace(h[3:])
		} else if strings.HasPrefix(lower, "subject:") {
			details["subject"] = strings.TrimSpace(h[8:])
		}
	}

	fullContent := strings.Join(headers, "\n") + "\n" + body.String()
	matches := ScanText(fullContent)
	if len(matches) > 0 {
		action, _, rule := m.engine.Evaluate(apitypes.EventType("email_sensitive"), fullContent[:min(len(fullContent), 500)])
		if rule == nil {
			return
		}
		types := make([]string, 0, len(matches))
		for _, m := range matches {
			types = append(types, m.Type)
		}
		details["match_types"] = strings.Join(uniqueStrings(types), ",")
		details["matched_value"] = matches[0].Value
		enrichPolicyDetails(details, rule, action)
		notifyIfNeeded(action, rule, details)

		log.Warn().
			Str("from", details["from"]).
			Str("to", details["to"]).
			Str("types", details["match_types"]).
			Msg("e-postada hassas veri tespit edildi")

		m.reporter.Send(apitypes.Event{
			Type:      "email_sensitive",
			Severity:  apitypes.SeverityCritical,
			Details:   details,
			Timestamp: time.Now().UTC(),
		})
	}
}

func (m *EmailMonitor) checkThunderbirdSent() {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return
	}

	thunderbirdBase := filepath.Join(homeDir, ".thunderbird")
	profiles, _ := filepath.Glob(filepath.Join(thunderbirdBase, "*.default*", "Mail", "Local Folders", "Sent"))
	profiles2, _ := filepath.Glob(filepath.Join(thunderbirdBase, "*.default*", "Mail", "*", "Sent"))
	profiles = append(profiles, profiles2...)

	for _, sentDir := range profiles {
		fi, err := os.Stat(sentDir)
		if err != nil {
			continue
		}
		prevSize := m.watchedFiles[sentDir]
		if fi.Size() > prevSize+1024 {
			m.watchedFiles[sentDir] = fi.Size()
			action, _, rule := m.engine.Evaluate(apitypes.EventType("email_sent"), "thunderbird_sent")
			if rule == nil {
				continue
			}
			details := map[string]string{
				"source":  "thunderbird_sent",
				"profile": sentDir,
				"action":  "email_sent",
			}
			enrichPolicyDetails(details, rule, action)
			m.reporter.Send(apitypes.Event{
				Type:      "email_sent",
				Severity:  apitypes.SeverityInfo,
				Details:   details,
				Timestamp: time.Now().UTC(),
			})
		}
	}
}

func (m *EmailMonitor) checkSMTPProcesses() {
	smtpApps := []string{"sendmail", "postfix", "exim4", "msmtp", "mutt", "thunderbird", "evolution"}
	entries, _ := os.ReadDir("/proc")

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		comm := strings.TrimSpace(readFileStr(fmt.Sprintf("/proc/%s/comm", entry.Name())))
		for _, app := range smtpApps {
			if strings.HasPrefix(comm, app) {
				key := entry.Name() + ":smtp:" + comm
				if !m.isSeenRecently(key) {
					m.setSeenRecently(key)
					action, _, rule := m.engine.Evaluate(apitypes.EventType("email_client_active"), comm)
					if rule == nil {
						continue
					}
					details := map[string]string{
						"pid":    entry.Name(),
						"app":    comm,
						"action": "smtp_activity",
					}
					enrichPolicyDetails(details, rule, action)
					m.reporter.Send(apitypes.Event{
						Type:      "email_client_active",
						Severity:  apitypes.SeverityInfo,
						Details:   details,
						Timestamp: time.Now().UTC(),
					})
				}
			}
		}
	}
}

func (m *EmailMonitor) isSeenRecently(key string) bool {
	val, ok := m.watchedFiles[key]
	return ok && time.Now().Unix()-val < 300
}

func (m *EmailMonitor) setSeenRecently(key string) {
	m.watchedFiles[key] = time.Now().Unix()
}

func readFileStr(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}
