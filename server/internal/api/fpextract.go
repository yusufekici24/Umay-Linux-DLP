package api

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"path/filepath"
	"strings"
)

// Yüklenen referans dokümandan metin çıkarma. Ajandaki
// agent/internal/monitor/file.go extractTextFromFile ile aynı temsili üretmesi
// gerekir (aynı formatlar, aynı yaklaşım); ikisi de sonrasında
// normalizeFingerprintText'ten geçtiği için küçük biçim farkları tolere edilir.
func extractTextForFingerprint(filename string, data []byte) string {
	ext := strings.ToLower(filepath.Ext(filename))

	switch ext {
	case ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp":
		return extractOfficeTextBytes(data)
	case ".pdf":
		return extractPDFTextBytes(data)
	case ".rtf":
		return extractRTFTextBytes(data)
	case ".doc", ".xls", ".ppt":
		return extractPrintableStrings(data, 512*1024)
	default:
		// Magic-byte tespiti: uzantı yanıltıcı/boş olabilir.
		switch {
		case bytes.HasPrefix(data, []byte("%PDF")):
			return extractPDFTextBytes(data)
		case bytes.HasPrefix(data, []byte("PK\x03\x04")):
			return extractOfficeTextBytes(data)
		case bytes.HasPrefix(data, []byte(`{\rtf`)):
			return extractRTFTextBytes(data)
		}
		return readPlainTextBytes(data, 512*1024)
	}
}

func extractOfficeTextBytes(data []byte) string {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return ""
	}
	var sb strings.Builder
	for _, f := range r.File {
		if !isOfficeContentXML(f.Name) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		part, readErr := io.ReadAll(io.LimitReader(rc, 256*1024))
		rc.Close()
		if readErr != nil || len(part) == 0 {
			continue
		}
		sb.WriteString(xmlToPlainText(part))
		sb.WriteByte(' ')
	}
	return sb.String()
}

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

func extractPDFTextBytes(data []byte) string {
	if len(data) > 2*1024*1024 {
		data = data[:2*1024*1024]
	}
	if !bytes.HasPrefix(data, []byte("%PDF")) {
		return ""
	}
	var sb strings.Builder
	i := 0
	for i < len(data) {
		if data[i] == '(' {
			i++
			start := i
			depth := 1
			for i < len(data) && depth > 0 {
				if data[i] == '\\' {
					i += 2
					continue
				}
				if data[i] == '(' {
					depth++
				} else if data[i] == ')' {
					depth--
				}
				i++
			}
			end := i - 1
			if end > len(data) {
				end = len(data)
			}
			if end > start {
				for _, b := range data[start:end] {
					if b >= 32 && b < 127 {
						sb.WriteByte(b)
					}
				}
				sb.WriteByte(' ')
			}
		} else {
			i++
		}
	}
	result := sb.String()
	if len(strings.TrimSpace(result)) < 20 {
		return extractPrintableStrings(data, 2*1024*1024)
	}
	return result
}

func extractRTFTextBytes(data []byte) string {
	if len(data) < 5 || !bytes.HasPrefix(data, []byte(`{\rtf`)) {
		return ""
	}
	if len(data) > 512*1024 {
		data = data[:512*1024]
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

func extractPrintableStrings(data []byte, maxBytes int) string {
	if len(data) > maxBytes {
		data = data[:maxBytes]
	}
	var sb strings.Builder
	runStart := -1
	for i, b := range data {
		if b >= 32 && b < 127 {
			if runStart < 0 {
				runStart = i
			}
		} else {
			if runStart >= 0 && i-runStart >= 6 {
				sb.Write(data[runStart:i])
				sb.WriteByte(' ')
			}
			runStart = -1
		}
	}
	if runStart >= 0 && len(data)-runStart >= 6 {
		sb.Write(data[runStart:])
	}
	return sb.String()
}

func readPlainTextBytes(data []byte, maxBytes int) string {
	if len(data) == 0 {
		return ""
	}
	if len(data) > maxBytes {
		data = data[:maxBytes]
	}
	check := len(data)
	if check > 512 {
		check = 512
	}
	for _, b := range data[:check] {
		if b == 0 {
			return extractPrintableStrings(data, maxBytes)
		}
	}
	return string(data)
}
