package reporter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type DiskBuffer struct {
	mu          sync.Mutex
	dir         string
	maxBytes    int64
	currentF    *os.File
	currentSize int64
	maxFileSize int64
}

const defaultMaxFileBytes = 16 * 1024 * 1024

func NewDiskBuffer(dir string, maxMB int64) (*DiskBuffer, error) {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("buffer dizini oluşturulamadı: %w", err)
	}

	if maxMB <= 0 {
		maxMB = 1024
	}

	b := &DiskBuffer{
		dir:         dir,
		maxBytes:    maxMB * 1024 * 1024,
		maxFileSize: defaultMaxFileBytes,
	}

	if err := b.openNewFile(); err != nil {
		return nil, err
	}

	return b, nil
}

func (b *DiskBuffer) Write(event apitypes.Event) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.currentSize+int64(len(data)) > b.maxFileSize {
		b.currentF.Close()
		if err := b.openNewFile(); err != nil {
			return err
		}
	}

	total, _ := b.totalSize()
	if total+int64(len(data)) > b.maxBytes {
		b.evictOldest()
	}

	n, err := b.currentF.Write(data)
	if err != nil {
		return fmt.Errorf("buffer yazma hatası: %w", err)
	}
	b.currentSize += int64(n)
	return nil
}

func (b *DiskBuffer) ReadAll() ([]apitypes.Event, []string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.currentF != nil {
		_ = b.currentF.Close()
	}
	if err := b.openNewFile(); err != nil {
		return nil, nil, err
	}
	activePath := b.currentF.Name()

	allFiles, _ := filepath.Glob(filepath.Join(b.dir, "events-*.jsonl"))

	var events []apitypes.Event
	var readFiles []string
	for _, f := range allFiles {
		if f == activePath {
			continue
		}
		evs, err := readJSONL(f)
		if err != nil {
			log.Warn().Err(err).Str("file", f).Msg("buffer dosyası okunamadı, atlanıyor")
			continue
		}
		events = append(events, evs...)
		readFiles = append(readFiles, f)
	}

	return events, readFiles, nil
}

func (b *DiskBuffer) DeleteFiles(paths []string) {
	for _, p := range paths {
		if err := os.Remove(p); err != nil {
			log.Warn().Err(err).Str("file", p).Msg("buffer dosyası silinemedi")
		}
	}
}

func (b *DiskBuffer) Size() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	total, _ := b.totalSize()
	return total
}

func (b *DiskBuffer) SetMaxMB(mb int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxBytes = mb * 1024 * 1024
	log.Info().Int64("max_mb", mb).Msg("buffer max boyutu güncellendi")
}

func (b *DiskBuffer) openNewFile() error {
	name := filepath.Join(b.dir, fmt.Sprintf("events-%d.jsonl", time.Now().UnixNano()))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("yeni buffer dosyası açılamadı: %w", err)
	}
	b.currentF = f
	b.currentSize = 0
	return nil
}

func (b *DiskBuffer) totalSize() (int64, error) {
	files, err := filepath.Glob(filepath.Join(b.dir, "events-*.jsonl"))
	if err != nil {
		return 0, err
	}
	var total int64
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil {
			total += fi.Size()
		}
	}
	return total, nil
}

func (b *DiskBuffer) evictOldest() {
	files, _ := filepath.Glob(filepath.Join(b.dir, "events-*.jsonl"))
	if len(files) <= 1 {
		return
	}

	oldest := files[0]
	for _, f := range files[1:] {
		if f < oldest && f != b.currentF.Name() {
			oldest = f
		}
	}
	if oldest == b.currentF.Name() {
		return
	}
	if err := os.Remove(oldest); err == nil {
		log.Warn().Str("file", oldest).Msg("buffer dolu, en eski dosya silindi")
	}
}

func readJSONL(path string) ([]apitypes.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var events []apitypes.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e apitypes.Event
		if err := json.Unmarshal(line, &e); err != nil {
			log.Warn().Err(err).Msg("geçersiz event satırı, atlanıyor")
			continue
		}
		events = append(events, e)
	}
	return events, scanner.Err()
}
