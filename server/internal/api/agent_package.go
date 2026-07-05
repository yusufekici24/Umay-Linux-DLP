package api

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"gorm.io/gorm"
)

type AgentPackageHandler struct {
	db      *gorm.DB
	debPath string
}

func NewAgentPackageHandler(db *gorm.DB, debPath string) *AgentPackageHandler {
	return &AgentPackageHandler{db: db, debPath: debPath}
}

func (h *AgentPackageHandler) Download(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())

	serverIP := h.getSetting("server_external_ip")
	agentPort := h.getSetting("server_agent_port")
	adminPort := h.getSetting("server_admin_port")
	token := h.getSetting("mass_enrollment_token")

	if serverIP == "" {
		writeError(w, http.StatusBadRequest,
			"sunucu IP'si tanımlanmamış — Ayarlar > server_external_ip alanını doldurun")
		return
	}
	if token == "" {
		writeError(w, http.StatusInternalServerError, "enrollment token bulunamadı")
		return
	}
	if agentPort == "" {
		agentPort = "8443"
	}
	if adminPort == "" {
		adminPort = "9443"
	}

	setupConf := fmt.Sprintf(`# LinuxDLP Agent Kurulum Yapılandırması
# Sunucu tarafından otomatik oluşturulmuştur — değiştirmeyin.

SERVER_IP=%s
AGENT_PORT=%s
ADMIN_PORT=%s
ENROLLMENT_TOKEN=%s
`, serverIP, agentPort, adminPort, token)

	readme := fmt.Sprintf(`LinuxDLP Agent Kurulum Kılavuzu
================================

1. setup.conf ve dlp-agent.deb dosyalarını hedef makineye kopyalayın:

   scp setup.conf dlp-agent.deb root@HEDEF_IP:/etc/dlp-agent/

2. Hedef makinede paketi kurun:

   dpkg -i /etc/dlp-agent/dlp-agent.deb

   Paket otomatik olarak:
   - %s:%s adresine bağlanır
   - Sertifika imzalatır
   - dlp-agent servisini başlatır

3. Durumu kontrol edin:

   systemctl status dlp-agent
   journalctl -u dlp-agent -f

Bu paket %s sunucusuna özeldir.
Oluşturulma: %s
`, serverIP, adminPort, serverIP, time.Now().UTC().Format(time.RFC3339))

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	writeZipEntry := func(name, content string) {
		f, _ := zw.Create(name)
		f.Write([]byte(content))
	}

	writeZipEntry("setup.conf", setupConf)
	writeZipEntry("README.txt", readme)

	debName := filepath.Base(h.debPath)
	if debData, err := os.ReadFile(h.debPath); err == nil {
		f, _ := zw.Create(debName)
		f.Write(debData)
	} else {
		writeZipEntry("UYARI.txt",
			"dlp-agent.deb bu pakete dahil edilemedi.\n"+
				"Sunucuda "+h.debPath+" dosyasının mevcut olduğundan emin olun.\n")
	}

	zw.Close()

	writeAudit(h.db, "admin", caller.ActorID, "agent.package.download", "agent_package", "",
		extractIP(r), "agent paketi indirildi: server="+serverIP)

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="dlp-agent-package.zip"`)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", buf.Len()))
	w.WriteHeader(http.StatusOK)
	w.Write(buf.Bytes())
}

func (h *AgentPackageHandler) PackageInfo(w http.ResponseWriter, r *http.Request) {
	info, err := os.Stat(h.debPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent paketi sunucuda bulunamadı: "+h.debPath)
		return
	}

	pkgVersion := "bilinmiyor"
	if out, err := exec.Command("dpkg-deb", "-f", h.debPath, "Version").Output(); err == nil {
		if v := strings.TrimSpace(string(out)); v != "" {
			pkgVersion = v
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":     pkgVersion,
		"size_bytes":  info.Size(),
		"modified_at": info.ModTime().UTC(),
	})
}

func (h *AgentPackageHandler) RegenerateToken(w http.ResponseWriter, r *http.Request) {
	caller := auth.GetClaims(r.Context())

	var oldSetting models.AppSetting
	if err := h.db.Where("key = ?", "mass_enrollment_token").First(&oldSetting).Error; err == nil && oldSetting.Value != "" {
		h.db.Where("token = ?", oldSetting.Value).Delete(&models.EnrollmentToken{})
	}

	newToken, err := secureHexToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token üretilemedi")
		return
	}

	et := models.EnrollmentToken{
		Token:       newToken,
		Description: "mass-enrollment (rotated)",
		MaxUses:     -1,
		ExpiresAt:   time.Now().UTC().Add(10 * 365 * 24 * time.Hour),
		CreatedBy:   "system",
	}
	if err := h.db.Create(&et).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "token DB'e yazılamadı")
		return
	}
	h.db.Model(&models.AppSetting{}).Where("key = ?", "mass_enrollment_token").Update("value", newToken)

	writeAudit(h.db, "admin", caller.ActorID, "agent.token.regenerate", "enrollment_token", "",
		extractIP(r), "mass enrollment token yenilendi")

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "token yenilendi"})
}

func (h *AgentPackageHandler) getSetting(key string) string {
	var s models.AppSetting
	if err := h.db.Where("key = ?", key).First(&s).Error; err != nil {
		return ""
	}
	return s.Value
}

func secureHexToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
