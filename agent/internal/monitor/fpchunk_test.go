package monitor

import (
	"math/rand"
	"strings"
	"testing"
)

// deterministik sahte doküman: kelime benzeri tokenlar (gerçekçi sınır dağılımı)
func fakeDoc(seed int64, words int) string {
	r := rand.New(rand.NewSource(seed))
	var sb strings.Builder
	for i := 0; i < words; i++ {
		n := 3 + r.Intn(9)
		for j := 0; j < n; j++ {
			sb.WriteByte(byte('a' + r.Intn(26)))
		}
		sb.WriteByte(' ')
	}
	return sb.String()
}

func TestNormalizeFingerprintText(t *testing.T) {
	got := string(normalizeFingerprintText("  Merhaba\t DÜNYA \n\n test "))
	want := "merhaba dünya test"
	if got != want {
		t.Fatalf("normalize: %q, beklenen %q", got, want)
	}
}

func TestFingerprintChunksDeterministic(t *testing.T) {
	doc := normalizeFingerprintText(fakeDoc(1, 4000))
	a := fingerprintChunks(doc)
	b := fingerprintChunks(doc)
	if len(a) == 0 {
		t.Fatal("parça üretilmedi")
	}
	if len(a) != len(b) {
		t.Fatalf("deterministik değil: %d != %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("parça %d farklı", i)
		}
	}
}

func TestMatchTextExactAndPartial(t *testing.T) {
	db := NewFingerprintDB("")
	doc := fakeDoc(42, 6000)
	norm := normalizeFingerprintText(doc)
	db.Add(FingerprintEntry{
		Hash:        fingerprintDigest(norm),
		Name:        "Gizli Rapor",
		Category:    "finans",
		ChunkHashes: fingerprintChunks(norm),
	})

	// Birebir kopya → %100.
	if e, sim := db.MatchText(doc); e == nil || sim != 100 {
		t.Fatalf("birebir kopya eşleşmeliydi (sim=%d)", sim)
	}

	// Kısmi kopya: dokümanın %75'i + başına yabancı metin eklenmiş.
	partial := fakeDoc(7, 500) + doc[:len(doc)*3/4]
	e, sim := db.MatchText(partial)
	if e == nil {
		t.Fatal("kısmi kopya eşleşmeliydi")
	}
	if e.Name != "Gizli Rapor" {
		t.Fatalf("yanlış eşleşme: %s", e.Name)
	}
	if sim < fpSimilarityThreshold || sim >= 100 {
		t.Fatalf("kısmi benzerlik beklenen aralıkta değil: %d", sim)
	}

	// Tamamen farklı içerik → eşleşme yok.
	if e, _ := db.MatchText(fakeDoc(99, 6000)); e != nil {
		t.Fatalf("farklı içerik eşleşmemeliydi: %s", e.Name)
	}
}

func TestMatchTextSmallDocNoFuzzy(t *testing.T) {
	db := NewFingerprintDB("")
	small := normalizeFingerprintText("kısa metin, benzerlik için çok küçük")
	db.Add(FingerprintEntry{
		Hash:        fingerprintDigest(small),
		Name:        "Küçük Not",
		ChunkHashes: fingerprintChunks(small),
	})

	// Birebir → tam hash ile yine yakalanır.
	if e, sim := db.MatchText("kısa   METİN, benzerlik için çok küçük"); e == nil || sim != 100 {
		t.Fatalf("normalize sonrası birebir eşleşmeliydi (sim=%d)", sim)
	}
}
