package monitor

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

const (
	testTCKN = "10000000146"
	testCard = "4111111111111111"
)

func scanPath(t *testing.T, path string, limit int64) *contentSink {
	t.Helper()
	s := newSink(true)
	extractFile(path, limit, s)
	return s
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func hasType(s *contentSink, typ string) bool {
	for _, m := range s.matches {
		if m.Type == typ {
			return true
		}
	}
	return false
}

func zipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, d := range files {
		w, _ := zw.Create(n)
		w.Write(d)
	}
	zw.Close()
	return b.Bytes()
}

func gzBytes(data []byte) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(data)
	zw.Close()
	return b.Bytes()
}

func tarBytes(files map[string][]byte) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for n, d := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(d)), Typeflag: tar.TypeReg})
		tw.Write(d)
	}
	tw.Close()
	return b.Bytes()
}

func TestExtract_PlainTextBeyond128KB(t *testing.T) {
	pad := strings.Repeat("lorem ipsum ", 30000) // ~360 KB
	p := writeTemp(t, "a.csv", []byte(pad+"\nad,"+testTCKN+"\n"))
	if s := scanPath(t, p, 10<<20); !hasType(s, "tckn") {
		t.Fatal("128KB sonrasındaki TCKN yakalanmadı")
	}
}

func TestExtract_MatchAcrossChunkBoundary(t *testing.T) {
	// TCKN tam scanChunk sınırına denk gelir (ilk 5 hane parça 1'de, kalan 6 parça 2'de).
	pad := strings.Repeat(" ", scanChunk-5)
	p := writeTemp(t, "a.txt", []byte(pad+testTCKN+" son"))
	if s := scanPath(t, p, 10<<20); !hasType(s, "tckn") {
		t.Fatal("parça sınırındaki eşleşme kaçtı")
	}
	// add() yolu (bellekteki metin) için de aynı.
	s := newSink(true)
	s.add(pad + testCard + " x")
	if !hasType(s, "credit_card") {
		t.Fatal("add() parça sınırındaki kart kaçtı")
	}
}

func TestExtract_SizeLimitNoted(t *testing.T) {
	p := writeTemp(t, "a.txt", []byte(strings.Repeat("x ", 5000)+testTCKN))
	s := scanPath(t, p, 1000)
	if hasType(s, "tckn") || strings.Join(s.reasons, ",") != reasonSize {
		t.Fatalf("beklenen size_limit ve eşleşmesiz, reasons=%v", s.reasons)
	}
}

func TestExtract_BakExtensionStillScanned(t *testing.T) {
	p := writeTemp(t, "tckn.csv.bak", []byte("ad,"+testTCKN))
	if !hasType(scanPath(t, p, 1<<20), "tckn") {
		t.Fatal(".bak içeriği taranmadı")
	}
	// uzantı değiştirilmiş zip
	p = writeTemp(t, "x.bak", zipBytes(t, map[string][]byte{"a.txt": []byte(testTCKN)}))
	if !hasType(scanPath(t, p, 1<<20), "tckn") {
		t.Fatal("yeniden adlandırılmış zip taranmadı")
	}
}

func TestExtract_UTF16(t *testing.T) {
	u := utf16.Encode([]rune("ad;kart\nali;" + testCard + "\n"))
	le := []byte{0xFF, 0xFE}
	be := []byte{0xFE, 0xFF}
	for _, c := range u {
		le = append(le, byte(c), byte(c>>8))
		be = append(be, byte(c>>8), byte(c))
	}
	for name, data := range map[string][]byte{"le.csv": le, "be.csv": be, "le.bak": le} {
		if !hasType(scanPath(t, writeTemp(t, name, data), 1<<20), "credit_card") {
			t.Errorf("%s: UTF-16 CSV yakalanmadı", name)
		}
	}
}

func buildPDF(content string, flate bool, extra string) []byte {
	body := []byte(content)
	filter := ""
	if flate {
		var b bytes.Buffer
		zw := zlib.NewWriter(&b)
		zw.Write(body)
		zw.Close()
		body = b.Bytes()
		filter = "/Filter /FlateDecode "
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%%PDF-1.4\n1 0 obj\n<< %s/Length %d >>\nstream\n", filter, len(body))
	out.Write(body)
	out.WriteString("\nendstream\nendobj\n" + extra + "trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return out.Bytes()
}

func TestExtract_PDFFlate(t *testing.T) {
	// TCKN TJ dizisinde kerning ile bölünmüş, kart Tj ile.
	content := "BT /F1 12 Tf [(1000)-20(0000)10(146)] TJ ET BT (Kart: " + testCard + ") Tj ET"
	s := scanPath(t, writeTemp(t, "a.pdf", buildPDF(content, true, "")), 1<<20)
	if !hasType(s, "tckn") || !hasType(s, "credit_card") {
		t.Fatalf("Flate'li PDF içeriği yakalanmadı: %+v", s.matches)
	}
	// Uzantısız ve .bak: içerik imzasıyla
	if !hasType(scanPath(t, writeTemp(t, "a.bak", buildPDF(content, true, "")), 1<<20), "tckn") {
		t.Fatal("uzantısı değişmiş PDF taranmadı")
	}
}

func TestExtract_PDFBrokenAndEncrypted(t *testing.T) {
	good := buildPDF("BT (xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx) Tj ET", true, "")
	for name, data := range map[string][]byte{
		"kesik":  good[:len(good)/2],
		"bozuk":  []byte("%PDF-1.4\nstream\n\x00\x01\x02(((\nendstream"),
		"bos":    []byte("%PDF"),
		"parens": []byte("%PDF-1.4 ((((((((((((((((((((((((((((((("),
	} {
		scanPath(t, writeTemp(t, name+".pdf", data), 1<<20) // panik olmamalı
	}
	enc := buildPDF("BT (x) Tj ET", true, "<< /Encrypt 5 0 R >>\n")
	s := scanPath(t, writeTemp(t, "e.pdf", enc), 1<<20)
	if len(s.reasons) != 1 || s.reasons[0] != reasonEncrypted {
		t.Fatalf("şifreli PDF için encrypted beklenirdi: %v", s.reasons)
	}
}

func TestExtract_Archives(t *testing.T) {
	inner := zipBytes(t, map[string][]byte{"in.txt": []byte("kart " + testCard)})
	cases := []struct {
		name string
		data []byte
		typ  string
	}{
		{"a.zip", zipBytes(t, map[string][]byte{"x/gizli.csv": []byte("a," + testTCKN)}), "tckn"},
		{"a.tar.gz", gzBytes(tarBytes(map[string][]byte{"d/gizli.csv": []byte("a," + testTCKN)})), "tckn"},
		{"a.tgz", gzBytes(tarBytes(map[string][]byte{"gizli.csv": []byte("a," + testTCKN)})), "tckn"},
		{"a.tar", tarBytes(map[string][]byte{"gizli.csv": []byte("a," + testTCKN)}), "tckn"},
		{"a.csv.gz", gzBytes([]byte("a," + testTCKN)), "tckn"},
		{"nested.zip", zipBytes(t, map[string][]byte{"i.zip": inner}), "credit_card"},
		{"zip.in.tgz", gzBytes(tarBytes(map[string][]byte{"i.zip": inner})), "credit_card"},
		{"docx.zip", zipBytes(t, map[string][]byte{"word/document.xml": []byte("<w:t>" + testTCKN + "</w:t>")}), "tckn"},
		{"a.docx", zipBytes(t, map[string][]byte{"word/document.xml": []byte("<w:t>" + testTCKN + "</w:t>")}), "tckn"},
	}
	for _, c := range cases {
		s := scanPath(t, writeTemp(t, c.name, c.data), 10<<20)
		if !hasType(s, c.typ) || len(s.reasons) != 0 {
			t.Errorf("%s: %s beklenirdi, matches=%v reasons=%v", c.name, c.typ, s.matches, s.reasons)
		}
	}
}

func TestExtract_OfficeZipNotDoubleScanned(t *testing.T) {
	// docx içindeki ilgisiz dosyalar (örn. gömülü blob) ofis yolunda taranmaz.
	d := zipBytes(t, map[string][]byte{
		"word/document.xml": []byte("<t>merhaba</t>"),
		"word/media/x.bin":  []byte(testTCKN),
	})
	if hasType(scanPath(t, writeTemp(t, "a.docx", d), 1<<20), "tckn") {
		t.Fatal("ofis zip'inde yalnızca içerik XML'leri taranmalı")
	}
}

func TestExtract_ZipBombLimits(t *testing.T) {
	// Oran: 50 MB sıfır ~50 KB'a sıkışır.
	bomb := zipBytes(t, map[string][]byte{"z.txt": make([]byte, 50<<20)})
	s := scanPath(t, writeTemp(t, "bomb.zip", bomb), 200<<20)
	if len(s.reasons) == 0 || s.reasons[0] != reasonArchive {
		t.Fatalf("zip bombası archive_limit vermeli: %v", s.reasons)
	}
	if s.buf.Len() > 1<<20 {
		t.Fatalf("bomba açılmamalıydı, %d bayt tutuldu", s.buf.Len())
	}
	// gzip bombası
	s = scanPath(t, writeTemp(t, "bomb.gz", gzBytes(make([]byte, 50<<20))), 200<<20)
	if len(s.reasons) == 0 || s.reasons[0] != reasonArchive {
		t.Fatalf("gzip bombası archive_limit vermeli: %v", s.reasons)
	}
	// Dosya sayısı
	many := map[string][]byte{}
	for i := 0; i <= maxArcFiles+5; i++ {
		many[fmt.Sprintf("f%d.txt", i)] = []byte("x")
	}
	s = scanPath(t, writeTemp(t, "many.zip", zipBytes(t, many)), 10<<20)
	if len(s.reasons) == 0 || s.reasons[0] != reasonArchive {
		t.Fatalf("dosya sayısı sınırı çalışmadı: %v", s.reasons)
	}
	// Toplam bayt: sıkışmayan veri, küçük limit
	rnd := make([]byte, 100<<10)
	rand.New(rand.NewSource(1)).Read(rnd)
	s = scanPath(t, writeTemp(t, "big.zip", zipBytes(t, map[string][]byte{"r.bin": rnd})), 40<<10)
	if len(s.reasons) == 0 {
		t.Fatal("toplam bayt sınırı çalışmadı")
	}
	// Derinlik: 2 iç içe seviye taranır, 3. değil.
	lvl := zipBytes(t, map[string][]byte{"t.txt": []byte(testTCKN)})
	for i := 0; i < 2; i++ {
		lvl = zipBytes(t, map[string][]byte{"n.zip": lvl})
	}
	if s := scanPath(t, writeTemp(t, "d2.zip", lvl), 1<<20); !hasType(s, "tckn") {
		t.Fatalf("derinlik 2 taranmalı: %v", s.reasons)
	}
	lvl = zipBytes(t, map[string][]byte{"n.zip": lvl})
	s = scanPath(t, writeTemp(t, "d3.zip", lvl), 1<<20)
	if hasType(s, "tckn") || len(s.reasons) == 0 || s.reasons[0] != reasonDepth {
		t.Fatalf("derinlik 3 reddedilmeli: %v", s.reasons)
	}
}

func TestScanFileContent_UnscannableDetails(t *testing.T) {
	m := &FileMonitor{maxSizeBytes: 1 << 20}
	cases := []struct {
		name   string
		data   []byte
		reason string
	}{
		{"bozuk.zip", []byte("PK\x03\x04garbage-not-a-zip"), reasonCorrupt},
		{"sifreli.pdf", buildPDF("BT (x) Tj ET", true, "<< /Encrypt 5 0 R >>\n"), reasonEncrypted},
		{"sifreli.docx", append([]byte{0xD0, 0xCF, 0x11, 0xE0}, make([]byte, 100)...), reasonCorrupt},
	}
	for _, c := range cases {
		d := map[string]string{}
		m.scanFileContent(writeTemp(t, c.name, c.data), d)
		if d["scan_status"] != "unscannable" || d["scan_reason"] != c.reason {
			t.Errorf("%s: details=%v", c.name, d)
		}
	}
	d := map[string]string{}
	m.scanFileContent(writeTemp(t, "ok.txt", []byte("merhaba "+testTCKN)), d)
	if d["scan_status"] != "" || d["match_types"] != "tckn" {
		t.Errorf("taranabilir dosyada scan_status olmamalı: %v", d)
	}
}
