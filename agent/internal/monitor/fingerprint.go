package monitor

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

type FingerprintDB struct {
	mu     sync.RWMutex
	hashes map[string]FingerprintEntry
	// chunkSets[entryHash] = o dokümanın parça hash kümesi (bulanık eşleme).
	chunkSets map[string]map[string]struct{}
	dbPath    string
}

type FingerprintEntry struct {
	Hash        string    `json:"hash"`
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	ChunkHashes []string  `json:"chunk_hashes,omitempty"`
	AddedAt     time.Time `json:"added_at"`
}

// Bulanık eşleşme eşiği: referans dokümanın parçalarının en az bu yüzdesi
// taranan içerikte bulunursa eşleşme sayılır. Küçük dokümanlarda yanlış
// pozitifi önlemek için ayrıca en az fpMinMatchChunks parça gerekir.
const (
	fpSimilarityThreshold = 60
	fpMinMatchChunks      = 3
)

func NewFingerprintDB(dbPath string) *FingerprintDB {
	db := &FingerprintDB{
		hashes:    make(map[string]FingerprintEntry),
		chunkSets: make(map[string]map[string]struct{}),
		dbPath:    dbPath,
	}
	db.loadFromDisk()
	return db
}

func (db *FingerprintDB) Add(entry FingerprintEntry) {
	db.mu.Lock()
	db.hashes[entry.Hash] = entry
	db.indexChunksLocked(entry)
	db.mu.Unlock()
	db.saveToDisk()
}

// indexChunksLocked entry'nin parça kümesini kurar (db.mu yazma kilidi altında).
func (db *FingerprintDB) indexChunksLocked(entry FingerprintEntry) {
	if len(entry.ChunkHashes) == 0 {
		delete(db.chunkSets, entry.Hash)
		return
	}
	set := make(map[string]struct{}, len(entry.ChunkHashes))
	for _, c := range entry.ChunkHashes {
		set[c] = struct{}{}
	}
	db.chunkSets[entry.Hash] = set
}

// AddFile dosyanın metnini çıkarıp normalize ederek parmak izini üretir —
// sunucunun upload akışıyla aynı temsil (normalize metin) üzerinden.
func (db *FingerprintDB) AddFile(filePath, name, category string) error {
	text := extractTextFromFile(filePath)
	if text == "" {
		return fmt.Errorf("dosyadan metin çıkarılamadı: %s", filePath)
	}
	norm := normalizeFingerprintText(text)

	db.Add(FingerprintEntry{
		Hash:        fingerprintDigest(norm),
		Name:        name,
		Category:    category,
		ChunkHashes: fingerprintChunks(norm),
		AddedAt:     time.Now().UTC(),
	})
	log.Info().Str("file", filePath).Msg("parmak izi eklendi")
	return nil
}

// MatchText çıkarılmış dosya metnini parmak izi veritabanıyla karşılaştırır.
// Önce birebir (tam hash), sonra parça-kesişimi ile bulanık eşleşme denenir.
// Benzerlik yüzdesi (0-100) ile birlikte en iyi eşleşmeyi döndürür.
func (db *FingerprintDB) MatchText(content string) (*FingerprintEntry, int) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if len(db.hashes) == 0 {
		return nil, 0
	}

	norm := normalizeFingerprintText(content)
	if len(norm) == 0 {
		return nil, 0
	}

	if entry, ok := db.hashes[fingerprintDigest(norm)]; ok {
		return &entry, 100
	}

	contentChunks := fingerprintChunks(norm)
	if len(contentChunks) == 0 {
		return nil, 0
	}
	contentSet := make(map[string]struct{}, len(contentChunks))
	for _, c := range contentChunks {
		contentSet[c] = struct{}{}
	}

	var best *FingerprintEntry
	bestSim := 0
	for hash, refSet := range db.chunkSets {
		if len(refSet) < fpMinChunks {
			continue
		}
		matched := 0
		for c := range refSet {
			if _, ok := contentSet[c]; ok {
				matched++
			}
		}
		if matched < fpMinMatchChunks {
			continue
		}
		sim := matched * 100 / len(refSet)
		if sim >= fpSimilarityThreshold && sim > bestSim {
			entry := db.hashes[hash]
			best = &entry
			bestSim = sim
		}
	}
	return best, bestSim
}

func (db *FingerprintDB) UpdateFromServer(entries []FingerprintEntry) {
	db.mu.Lock()
	db.hashes = make(map[string]FingerprintEntry, len(entries))
	db.chunkSets = make(map[string]map[string]struct{}, len(entries))
	for _, e := range entries {
		db.hashes[e.Hash] = e
		db.indexChunksLocked(e)
	}
	db.mu.Unlock()
	db.saveToDisk()
	log.Info().Int("count", len(entries)).Msg("parmak izi veritabanı güncellendi")
}

func (db *FingerprintDB) Count() int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return len(db.hashes)
}

func (db *FingerprintDB) loadFromDisk() {
	if db.dbPath == "" {
		return
	}
	data, err := os.ReadFile(db.dbPath)
	if err != nil {
		return
	}
	var entries []FingerprintEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		log.Warn().Err(err).Msg("parmak izi DB okunamadı")
		return
	}
	for _, e := range entries {
		db.hashes[e.Hash] = e
		db.indexChunksLocked(e)
	}
	log.Info().Int("count", len(db.hashes)).Msg("parmak izi DB diskten yüklendi")
}

func (db *FingerprintDB) saveToDisk() {
	if db.dbPath == "" {
		return
	}
	db.mu.RLock()
	entries := make([]FingerprintEntry, 0, len(db.hashes))
	for _, e := range db.hashes {
		entries = append(entries, e)
	}
	db.mu.RUnlock()

	data, err := json.Marshal(entries)
	if err != nil {
		return
	}
	_ = os.WriteFile(db.dbPath, data, 0600)
}

