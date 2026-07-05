package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/linuxdlp/server/internal/auth"
	"github.com/linuxdlp/server/internal/db/models"
	"github.com/linuxdlp/server/internal/ws"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// Yüklenebilecek referans doküman üst sınırı (metin çıkarma öncesi ham boyut).
const maxFingerprintUpload = 20 << 20

type FingerprintHandler struct {
	db  *gorm.DB
	hub *ws.Hub
}

func NewFingerprintHandler(db *gorm.DB, hub *ws.Hub) *FingerprintHandler {
	return &FingerprintHandler{db: db, hub: hub}
}

func (h *FingerprintHandler) List(w http.ResponseWriter, r *http.Request) {
	var fps []models.FileFingerprint
	if err := h.db.Order("created_at DESC").Find(&fps).Error; err != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	// Parça hash'leri panele gereksiz (büyük); sayısı yeterli.
	for i := range fps {
		fps[i].ChunkHashes = json.RawMessage("[]")
	}
	writeJSON(w, http.StatusOK, fps)
}

// Create multipart form bekler: file (doküman), name, category.
func (h *FingerprintHandler) Create(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(maxFingerprintUpload); err != nil {
		writeError(w, http.StatusBadRequest, "geçersiz form (dosya çok büyük olabilir)")
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "dosya gerekli")
		return
	}
	defer file.Close()

	name := sanitizeSearch(r.FormValue("name"), 128)
	if name == "" {
		name = header.Filename
	}
	category := sanitizeSearch(r.FormValue("category"), 64)

	data, err := io.ReadAll(io.LimitReader(file, maxFingerprintUpload+1))
	if err != nil || len(data) == 0 {
		writeError(w, http.StatusBadRequest, "dosya okunamadı")
		return
	}
	if len(data) > maxFingerprintUpload {
		writeError(w, http.StatusRequestEntityTooLarge, "dosya 20MB sınırını aşıyor")
		return
	}

	text := extractTextForFingerprint(header.Filename, data)
	norm := normalizeFingerprintText(text)
	if len(norm) < 64 {
		writeError(w, http.StatusUnprocessableEntity,
			"dokümandan yeterli metin çıkarılamadı (desteklenen: docx/xlsx/pptx/odt, pdf, rtf, düz metin)")
		return
	}

	chunks := fingerprintChunks(norm)
	chunkJSON, _ := json.Marshal(chunks)

	fp := models.FileFingerprint{
		Name:        name,
		Category:    category,
		Hash:        fingerprintDigest(norm),
		ChunkHashes: chunkJSON,
		ChunkCount:  len(chunks),
		SizeBytes:   int64(len(data)),
		Filename:    header.Filename,
	}
	claims := auth.GetClaims(r.Context())
	if claims != nil {
		fp.CreatedBy = claims.ActorID
	}

	if err := h.db.Create(&fp).Error; err != nil {
		// uniqueIndex(hash): aynı doküman zaten kayıtlı.
		writeError(w, http.StatusConflict, "bu doküman zaten parmak izi olarak kayıtlı")
		return
	}

	if claims != nil {
		writeAudit(h.db, "admin", claims.ActorID, "fingerprint_create", "fingerprint",
			strconv.FormatUint(uint64(fp.ID), 10), r.RemoteAddr, name)
	}
	h.broadcastSync()

	fp.ChunkHashes = json.RawMessage("[]")
	writeJSON(w, http.StatusCreated, fp)
}

func (h *FingerprintHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res := h.db.Delete(&models.FileFingerprint{}, "id = ?", id)
	if res.Error != nil {
		writeError(w, http.StatusInternalServerError, "dahili hata")
		return
	}
	if res.RowsAffected == 0 {
		writeError(w, http.StatusNotFound, "parmak izi bulunamadı")
		return
	}
	if claims := auth.GetClaims(r.Context()); claims != nil {
		writeAudit(h.db, "admin", claims.ActorID, "fingerprint_delete", "fingerprint", id, r.RemoteAddr, "")
	}
	h.broadcastSync()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// fingerprintEntriesForAgents ajanlara gönderilecek DTO listesini üretir.
// Policy yanıtına gömülür ve fingerprint_sync yayınında kullanılır.
func fingerprintEntriesForAgents(db *gorm.DB) []map[string]any {
	var fps []models.FileFingerprint
	if err := db.Find(&fps).Error; err != nil {
		return nil
	}
	entries := make([]map[string]any, 0, len(fps))
	for _, fp := range fps {
		var chunks []string
		_ = json.Unmarshal(fp.ChunkHashes, &chunks)
		entries = append(entries, map[string]any{
			"hash":         fp.Hash,
			"name":         fp.Name,
			"category":     fp.Category,
			"chunk_hashes": chunks,
		})
	}
	return entries
}

func (h *FingerprintHandler) broadcastSync() {
	if h.hub == nil {
		return
	}
	entries := fingerprintEntriesForAgents(h.db)
	if entries == nil {
		entries = []map[string]any{}
	}
	msg, _ := json.Marshal(map[string]any{"type": "fingerprint_sync", "entries": entries})
	h.hub.Broadcast(msg)
	log.Info().Int("count", len(entries)).Msg("parmak izi listesi ajanlara yayınlandı")
}
