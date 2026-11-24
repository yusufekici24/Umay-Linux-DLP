package monitor

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	scanChunk   = 1 << 20 // ScanText'e tek seferde verilen en çok metin
	scanOverlap = 4 << 10 // parça sınırındaki eşleşmeleri kaçırmamak için örtüşme
	maxRetained = 64 << 20
	entryMax    = 64 << 20  // arşivde bellekte açılan tek iç dosya üst sınırı
	archiveMax  = 256 << 20 // arşiv başına toplam açılmış bayt üst sınırı
	maxArcFiles = 1000
	maxArcDepth = 2
	maxArcRatio = 200 // açılmış/sıkıştırılmış oran sınırı (zip bombası)
)

// Taranamama nedenleri (olay ayrıntısında scan_reason).
const (
	reasonSize      = "size_limit"
	reasonEncrypted = "encrypted"
	reasonCorrupt   = "corrupt"
	reasonArchive   = "archive_limit"
	reasonDepth     = "archive_depth"
	reasonUnread    = "unreadable"
)

// contentSink çıkarılan metni hem politika motoru için (sınırlı) biriktirir hem
// de parça parça ScanText ile tarar. Taranamayan durumlar reasons'ta toplanır.
type contentSink struct {
	buf     strings.Builder
	doScan  bool
	matches []SensitiveMatch
	seen    map[string]bool
	reasons []string
}

func newSink(doScan bool) *contentSink {
	return &contentSink{doScan: doScan, seen: map[string]bool{}}
}

func (s *contentSink) note(reason string) {
	for _, r := range s.reasons {
		if r == reason {
			return
		}
	}
	s.reasons = append(s.reasons, reason)
}

func (s *contentSink) retain(text string) {
	if room := maxRetained - s.buf.Len(); room > 0 {
		if len(text) > room {
			text = text[:room]
		}
		s.buf.WriteString(text)
		s.buf.WriteByte(' ')
	}
}

func (s *contentSink) scan(text string) {
	if !s.doScan {
		return
	}
	for _, m := range ScanText(text) {
		if k := m.Type + ":" + m.Value; !s.seen[k] {
			s.seen[k] = true
			s.matches = append(s.matches, m)
		}
	}
}

// add bellekteki bir metni biriktirir ve örtüşen pencerelerle tarar.
func (s *contentSink) add(text string) {
	if text == "" {
		return
	}
	s.retain(text)
	for off := 0; ; off += scanChunk - scanOverlap {
		end := off + scanChunk
		if end >= len(text) {
			s.scan(text[off:])
			return
		}
		s.scan(text[off:end])
	}
}

type budget struct {
	remaining int64
	files     int
}

func newBudget(limit int64) *budget {
	if limit > archiveMax {
		limit = archiveMax
	}
	return &budget{remaining: limit}
}

// readCapped en çok n bayt okur; kaynakta daha fazlası varsa more=true.
func readCapped(r io.Reader, n int64) (data []byte, more bool, err error) {
	if n < 0 {
		n = 0
	}
	data, err = io.ReadAll(io.LimitReader(r, n+1))
	if int64(len(data)) > n {
		return data[:n], true, err
	}
	return data, false, err
}

// extractTextFromFile parmak izi gibi tarama gerektirmeyen çağıranlar içindir.
func extractTextFromFile(path string) string {
	s := newSink(false)
	extractFile(path, maxRetained, s)
	return s.buf.String()
}

// extractFile dosyanın metnini s'e çıkarır; limit en çok okunacak bayttır.
func extractFile(path string, limit int64, s *contentSink) {
	f, err := os.Open(path)
	if err != nil {
		s.note(reasonUnread)
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > limit {
		s.note(reasonSize)
	}
	ext := strings.ToLower(filepath.Ext(path))
	b := newBudget(limit)

	switch ext {
	case ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".zip", ".jar":
		scanZipFile(f, s, b, 0)
	case ".gz", ".tgz":
		scanGzip(f, strings.TrimSuffix(path, ext), s, b, 0)
	case ".tar":
		scanTar(f, s, b, 0)
	case ".doc", ".xls", ".ppt":
		scanBinaryStrings(f, 512*1024, s)
	case ".pdf":
		pdfFromReader(f, limit, s)
	case ".rtf":
		data, _, _ := readCapped(f, 512*1024)
		s.add(rtfText(data))
	case ".txt", ".csv", ".log", ".sql", ".json", ".xml",
		".html", ".htm", ".md", ".rst", ".yaml", ".yml",
		".ini", ".conf", ".cfg", ".properties", ".env",
		".py", ".js", ".ts", ".go", ".java", ".cs", ".rb",
		".sh", ".bash", ".zsh", ".ps1":
		streamText(f, limit, s)
	default:
		// Uzantı güvenilir değil (.bak, uzantısız, yeniden adlandırılmış arşiv):
		// önce içerik imzasına bak.
		head := make([]byte, 512)
		n, _ := io.ReadFull(f, head)
		f.Seek(0, io.SeekStart)
		switch sniff(head[:n]) {
		case "pdf":
			pdfFromReader(f, limit, s)
		case "zip":
			scanZipFile(f, s, b, 0)
		case "gzip":
			scanGzip(f, strings.TrimSuffix(path, ext), s, b, 0)
		case "tar":
			scanTar(f, s, b, 0)
		case "rtf":
			data, _, _ := readCapped(f, 512*1024)
			s.add(rtfText(data))
		case "ole":
			scanBinaryStrings(f, 512*1024, s)
		default:
			if !streamText(f, limit, s) && ext != "" {
				f.Seek(0, io.SeekStart)
				scanBinaryStrings(f, 64*1024, s)
			}
		}
	}
}

func sniff(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte("%PDF")):
		return "pdf"
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		return "zip"
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return "gzip"
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return "tar"
	case bytes.HasPrefix(head, []byte(`{\rtf`)):
		return "rtf"
	case bytes.HasPrefix(head, []byte{0xD0, 0xCF, 0x11, 0xE0}):
		return "ole"
	}
	return ""
}

// streamText düz metni (UTF-8 / BOM'lu UTF-16) limit'e kadar parça parça tarar.
// Metin değilse (NUL içeriyorsa) false döner.
func streamText(r io.Reader, limit int64, s *contentSink) bool {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(512)
	enc := 0 // 0=utf8, 1=utf16le, 2=utf16be
	switch {
	case bytes.HasPrefix(head, []byte{0xFF, 0xFE}):
		enc = 1
		br.Discard(2)
	case bytes.HasPrefix(head, []byte{0xFE, 0xFF}):
		enc = 2
		br.Discard(2)
	case bytes.HasPrefix(head, []byte{0xEF, 0xBB, 0xBF}):
		br.Discard(3)
	case bytes.IndexByte(head, 0) >= 0:
		return false
	}
	buf := make([]byte, scanChunk)
	var odd []byte
	carry := ""
	for total := int64(0); total < limit; {
		want := int64(len(buf))
		if limit-total < want {
			want = limit - total
		}
		n, err := io.ReadFull(br, buf[:want])
		total += int64(n)
		if n > 0 {
			block := string(buf[:n])
			if enc != 0 {
				block = decodeUTF16(append(odd, buf[:n]...), enc == 2, &odd)
			}
			s.retain(block)
			text := carry + block
			s.scan(text)
			carry = text
			if len(carry) > scanOverlap {
				carry = carry[len(carry)-scanOverlap:]
			}
		}
		if err != nil {
			break
		}
	}
	return true
}

// decodeUTF16 çift sayıda baytı çözer; artan tek bayt rest'e yazılır.
func decodeUTF16(data []byte, be bool, rest *[]byte) string {
	*rest = append([]byte(nil), data[len(data)&^1:]...)
	data = data[:len(data)&^1]
	u := make([]uint16, len(data)/2)
	for i := range u {
		if be {
			u[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
		} else {
			u[i] = uint16(data[2*i+1])<<8 | uint16(data[2*i])
		}
	}
	return string(utf16.Decode(u))
}

// textFromBytes bellekteki veriyi metne çevirir; metin değilse ok=false.
func textFromBytes(data []byte) (string, bool) {
	var rest []byte
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		return decodeUTF16(data[2:], false, &rest), true
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return decodeUTF16(data[2:], true, &rest), true
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return string(data[3:]), true
	}
	if bytes.IndexByte(data[:min(len(data), 512)], 0) >= 0 {
		return "", false
	}
	return string(data), true
}

func binaryStrings(buf []byte) string {
	var sb strings.Builder
	runStart := -1
	for i, b := range buf {
		if b >= 32 && b < 127 {
			if runStart < 0 {
				runStart = i
			}
		} else {
			if runStart >= 0 && i-runStart >= 6 {
				sb.Write(buf[runStart:i])
				sb.WriteByte(' ')
			}
			runStart = -1
		}
	}
	if runStart >= 0 && len(buf)-runStart >= 6 {
		sb.Write(buf[runStart:])
	}
	return sb.String()
}

func scanBinaryStrings(r io.Reader, maxBytes int64, s *contentSink) {
	data, _, _ := readCapped(r, maxBytes)
	s.add(binaryStrings(data))
}

// ---- zip ----

func scanZipFile(f *os.File, s *contentSink, b *budget, depth int) {
	st, err := f.Stat()
	if err != nil {
		s.note(reasonUnread)
		return
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		s.note(reasonCorrupt) // bozuk ya da şifreli (OLE sarmalı) ofis dosyası
		return
	}
	scanZip(zr, s, b, depth)
}

// scanZip ofis belgelerinde (docx/xlsx/odt ...) yalnızca içerik XML'lerini,
// diğer zip'lerde tüm iç dosyaları tarar; böylece ikisi çakışmaz.
func scanZip(zr *zip.Reader, s *contentSink, b *budget, depth int) {
	office := false
	for _, f := range zr.File {
		if isOfficeContentXML(f.Name) {
			office = true
			break
		}
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || (office && !isOfficeContentXML(f.Name)) {
			continue
		}
		if b.files++; b.files > maxArcFiles {
			s.note(reasonArchive)
			return
		}
		if f.Flags&1 != 0 {
			s.note(reasonEncrypted)
			continue
		}
		if f.UncompressedSize64 > 1<<20 && f.UncompressedSize64 > maxArcRatio*(f.CompressedSize64+1) {
			s.note(reasonArchive)
			continue
		}
		if int64(f.UncompressedSize64) > b.remaining {
			s.note(reasonArchive)
		}
		rc, err := f.Open()
		if err != nil {
			s.note(reasonCorrupt)
			continue
		}
		data, more, err := readCapped(rc, min(b.remaining, entryMax))
		rc.Close()
		b.remaining -= int64(len(data))
		if more {
			s.note(reasonArchive)
		}
		if err != nil && len(data) == 0 {
			s.note(reasonCorrupt)
			continue
		}
		if office {
			s.add(xmlToPlainText(data))
		} else {
			scanBytes(f.Name, data, s, b, depth)
		}
	}
}

// scanBytes arşiv içindeki bir dosyayı içerik imzasına göre işler.
func scanBytes(name string, data []byte, s *contentSink, b *budget, depth int) {
	kind := sniff(data[:min(len(data), 512)])
	switch kind {
	case "zip", "gzip", "tar":
		if depth+1 > maxArcDepth {
			s.note(reasonDepth)
			return
		}
	}
	switch kind {
	case "zip":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			s.note(reasonCorrupt)
			return
		}
		scanZip(zr, s, b, depth+1)
	case "gzip":
		scanGzip(bytes.NewReader(data), strings.TrimSuffix(name, filepath.Ext(name)), s, b, depth+1)
	case "tar":
		scanTar(bytes.NewReader(data), s, b, depth+1)
	case "pdf":
		pdfText(data, s)
	case "rtf":
		s.add(rtfText(data))
	case "ole":
		s.add(binaryStrings(data))
	default:
		if t, ok := textFromBytes(data); ok {
			s.add(t)
		} else {
			s.add(binaryStrings(data[:min(len(data), 64*1024)]))
		}
	}
}

// ---- gzip / tar ----

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

var errBomb = errors.New("sıkıştırma oranı sınırı aşıldı")

// bombReader açılmış bayt, sıkıştırılmış bayta göre orantısız büyürse durur.
type bombReader struct {
	r   io.Reader
	src *countReader
	out int64
}

func (b *bombReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.out += int64(n)
	if b.out > 1<<20 && b.out > maxArcRatio*(b.src.n+1) {
		return n, errBomb
	}
	return n, err
}

func scanGzip(r io.Reader, innerName string, s *contentSink, b *budget, depth int) {
	cr := &countReader{r: r}
	zr, err := gzip.NewReader(cr)
	if err != nil {
		s.note(reasonCorrupt)
		return
	}
	defer zr.Close()
	br := bufio.NewReader(&bombReader{r: zr, src: cr})
	head, _ := br.Peek(512)
	if sniff(head) == "tar" {
		scanTar(br, s, b, depth)
		return
	}
	data, more, err := readCapped(br, min(b.remaining, entryMax))
	b.remaining -= int64(len(data))
	if more || errors.Is(err, errBomb) {
		s.note(reasonArchive)
	} else if err != nil && len(data) == 0 {
		s.note(reasonCorrupt)
		return
	}
	scanBytes(innerName, data, s, b, depth)
}

func scanTar(r io.Reader, s *contentSink, b *budget, depth int) {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err != nil {
			if err != io.EOF {
				if errors.Is(err, errBomb) {
					s.note(reasonArchive)
				} else {
					s.note(reasonCorrupt)
				}
			}
			return
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if b.files++; b.files > maxArcFiles {
			s.note(reasonArchive)
			return
		}
		data, more, err := readCapped(tr, min(b.remaining, entryMax))
		b.remaining -= int64(len(data))
		if more || errors.Is(err, errBomb) {
			s.note(reasonArchive)
		}
		if errors.Is(err, errBomb) {
			return
		}
		scanBytes(h.Name, data, s, b, depth)
		if b.remaining <= 0 {
			s.note(reasonArchive)
			return
		}
	}
}

// ---- ofis / rtf ----

func isOfficeContentXML(name string) bool {
	name = strings.ToLower(name)
	return name == "word/document.xml" ||
		name == "content.xml" ||
		name == "xl/sharedstrings.xml" ||
		strings.HasPrefix(name, "xl/worksheets/sheet") && strings.HasSuffix(name, ".xml") ||
		strings.HasPrefix(name, "ppt/slides/slide") && strings.HasSuffix(name, ".xml") ||
		name == "word/footnotes.xml" ||
		name == "word/endnotes.xml" ||
		name == "word/comments.xml"
}

func xmlToPlainText(data []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	var sb strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if cd, ok := tok.(xml.CharData); ok {
			text := strings.TrimSpace(string(cd))
			if text != "" {
				sb.WriteString(text)
				sb.WriteByte(' ')
			}
		}
	}
	return sb.String()
}

func rtfText(data []byte) string {
	if len(data) < 5 || !bytes.HasPrefix(data, []byte(`{\rtf`)) {
		return ""
	}
	var sb strings.Builder
	i := 0
	for i < len(data) {
		switch data[i] {
		case '\\':
			i++
			if i < len(data) && data[i] == '\'' {
				i += 3
			} else {
				for i < len(data) && (data[i] >= 'a' && data[i] <= 'z' || data[i] >= 'A' && data[i] <= 'Z') {
					i++
				}
				for i < len(data) && (data[i] >= '0' && data[i] <= '9' || data[i] == '-') {
					i++
				}
			}
		case '{', '}':
			i++
		default:
			if data[i] >= 32 && data[i] < 127 {
				sb.WriteByte(data[i])
			} else if data[i] == '\n' || data[i] == '\r' {
				sb.WriteByte(' ')
			}
			i++
		}
	}
	return sb.String()
}

// ---- pdf ----

func pdfFromReader(r io.Reader, limit int64, s *contentSink) {
	data, more, _ := readCapped(r, min(limit, maxRetained))
	if more {
		s.note(reasonSize)
	}
	pdfText(data, s)
}

// pdfText PDF'ten metin çıkarır: FlateDecode akışlarını açar, metin
// operatörlerindeki (Tj/TJ) dizeleri toplar. Bozuk girdide panik etmez.
func pdfText(data []byte, s *contentSink) {
	defer func() { _ = recover() }()
	if !bytes.HasPrefix(data, []byte("%PDF")) {
		return
	}
	if bytes.Contains(data, []byte("/Encrypt")) {
		s.note(reasonEncrypted)
	}
	var sb strings.Builder
	pos := 0
	for pos < len(data) {
		i := bytes.Index(data[pos:], []byte("stream"))
		if i < 0 {
			break
		}
		i += pos
		if i >= 3 && string(data[i-3:i]) == "end" {
			pos = i + 6
			continue
		}
		sb.WriteString(pdfStrings(data[pos:i]))
		bodyStart := i + 6
		if bodyStart < len(data) && data[bodyStart] == '\r' {
			bodyStart++
		}
		if bodyStart < len(data) && data[bodyStart] == '\n' {
			bodyStart++
		}
		end := bytes.Index(data[bodyStart:], []byte("endstream"))
		if end < 0 {
			end = len(data) - bodyStart
		}
		body := data[bodyStart : bodyStart+end]
		pos = bodyStart + end

		dict := data[max(0, i-1024):i]
		if j := bytes.LastIndex(dict, []byte("obj")); j >= 0 {
			dict = dict[j:]
		}
		if bytes.Contains(dict, []byte("/Image")) {
			continue
		}
		if bytes.Contains(dict, []byte("/FlateDecode")) {
			zr, err := zlib.NewReader(bytes.NewReader(body))
			if err != nil {
				continue
			}
			out, _, _ := readCapped(zr, 16<<20) // kesik/bozuk akışta okunan kısım kullanılır
			sb.WriteString(pdfStrings(out))
		} else if !bytes.Contains(dict, []byte("/Filter")) {
			sb.WriteString(pdfStrings(body))
		}
	}
	if pos < len(data) {
		sb.WriteString(pdfStrings(data[pos:]))
	}
	text := sb.String()
	if len(strings.TrimSpace(text)) < 20 {
		text = binaryStrings(data[:min(len(data), 2<<20)])
	}
	s.add(text)
}

// pdfStrings içerik akışındaki (...) ve <hex> dizelerini çıkarır. TJ dizisi
// içinde ardışık parçalar bitiştirilir (kerning ile bölünmüş sayılar tek
// parça kalsın); yalnızca büyük negatif kerning boşluk sayılır.
func pdfStrings(buf []byte) string {
	var sb strings.Builder
	inArray := false
	emit := func(b byte) {
		if b >= 32 && b < 127 || b >= 160 {
			sb.WriteRune(rune(b))
		}
	}
	for i := 0; i < len(buf); {
		switch c := buf[i]; c {
		case '[':
			inArray = true
			i++
		case ']':
			inArray = false
			sb.WriteByte(' ')
			i++
		case '(':
			i++
			depth := 1
			for i < len(buf) && depth > 0 {
				c := buf[i]
				switch {
				case c == '\\' && i+1 < len(buf):
					i++
					switch e := buf[i]; {
					case e >= '0' && e <= '7':
						v := 0
						for k := 0; k < 3 && i < len(buf) && buf[i] >= '0' && buf[i] <= '7'; k++ {
							v = v*8 + int(buf[i]-'0')
							i++
						}
						emit(byte(v))
						continue
					case e == 'n' || e == 'r' || e == 't':
						sb.WriteByte(' ')
					case e == '\n' || e == '\r':
					default:
						emit(e)
					}
				case c == '(':
					depth++
					emit(c)
				case c == ')':
					depth--
					if depth > 0 {
						emit(c)
					}
				default:
					emit(c)
				}
				i++
			}
			if !inArray {
				sb.WriteByte(' ')
			}
		case '<':
			if i+1 < len(buf) && buf[i+1] == '<' {
				i += 2
				continue
			}
			j := bytes.IndexByte(buf[i:], '>')
			if j < 0 || j > 4096 {
				i++
				continue
			}
			hex := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
					return -1
				}
				return r
			}, string(buf[i+1:i+j]))
			if len(hex)%2 == 1 {
				hex += "0"
			}
			for k := 0; k+1 < len(hex); k += 2 {
				v, err := strconv.ParseUint(hex[k:k+2], 16, 8)
				if err != nil {
					break
				}
				emit(byte(v))
			}
			if !inArray {
				sb.WriteByte(' ')
			}
			i += j + 1
		default:
			if inArray && (c == '-' || c >= '0' && c <= '9') {
				j := i
				for j < len(buf) && (buf[j] == '-' || buf[j] == '.' || buf[j] >= '0' && buf[j] <= '9') {
					j++
				}
				if v, err := strconv.ParseFloat(string(buf[i:j]), 64); err == nil && v < -200 {
					sb.WriteByte(' ')
				}
				i = j
				continue
			}
			i++
		}
	}
	return sb.String()
}
