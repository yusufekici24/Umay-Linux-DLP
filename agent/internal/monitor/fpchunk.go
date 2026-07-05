package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
)

// Doküman parmak izi parçalama (content-defined chunking).
//
// DİKKAT: Bu algoritma sunucudaki server/internal/api/fpchunk.go ile BİREBİR
// aynı kalmalıdır — sunucu referans dokümanı parçalar, ajan taranan içeriği
// aynı şekilde parçalayıp kesişimi ölçer. Tek taraflı değişiklik eşleşmeyi
// sessizce bozar.
//
// Yaklaşım: metin normalize edilir (küçük harf + boşluk sadeleştirme), gear
// rolling hash ile içerik-tanımlı sınırlarda ~1KB'lik parçalara bölünür ve her
// parçanın SHA-256'sının ilk 16 baytı saklanır. İçerik-tanımlı sınırlar
// sayesinde dokümanın başına/ortasına ekleme yapılsa bile sonraki parçalar
// kaymaz — kısmi kopyalar yakalanır.
const (
	fpBoundaryMask = 0x3FF // ortalama parça ~1KB (hash & mask == 0)
	fpMinChunkLen  = 256
	fpMaxChunkLen  = 4096
	// Bundan az parça üreten doküman benzerlik kıyası için çok küçüktür;
	// yalnızca birebir (tam hash) eşleşme kullanılır.
	fpMinChunks = 4
)

// fpGearTable deterministik pseudo-random tablo (splitmix64, sabit tohum).
// İki tarafta da aynı üretildiği için tabloyu gömmek yerine hesaplıyoruz.
var fpGearTable = func() [256]uint64 {
	var t [256]uint64
	state := uint64(0x9E3779B97F4A7C15)
	for i := range t {
		state += 0x9E3779B97F4A7C15
		z := state
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		t[i] = z ^ (z >> 31)
	}
	return t
}()

// normalizeFingerprintText biçim değişikliklerine (DOCX→PDF, satır sonları,
// büyük/küçük harf) dayanıklılık için metni kanonik forma indirger.
func normalizeFingerprintText(s string) []byte {
	var sb strings.Builder
	sb.Grow(len(s))
	prevSpace := true
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !prevSpace {
				sb.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		sb.WriteRune(unicode.ToLower(r))
		prevSpace = false
	}
	return []byte(strings.TrimRight(sb.String(), " "))
}

// fingerprintChunks normalize edilmiş içeriği içerik-tanımlı sınırlarla böler
// ve her parçanın kısaltılmış SHA-256'sını (32 hex karakter) döndürür.
func fingerprintChunks(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	chunks := make([]string, 0, len(data)/1024+1)
	start := 0
	var h uint64
	for i, b := range data {
		h = (h << 1) + fpGearTable[b]
		clen := i - start + 1
		if (clen >= fpMinChunkLen && h&fpBoundaryMask == 0) || clen >= fpMaxChunkLen {
			chunks = append(chunks, chunkHash(data[start:i+1]))
			start = i + 1
			h = 0
		}
	}
	if start < len(data) {
		chunks = append(chunks, chunkHash(data[start:]))
	}
	return chunks
}

func chunkHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// fingerprintDigest normalize edilmiş içeriğin tam SHA-256'sı — birebir
// eşleşme ve sunucu tarafında tekilleştirme için.
func fingerprintDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
