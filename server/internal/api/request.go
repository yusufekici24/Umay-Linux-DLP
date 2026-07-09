package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"gorm.io/gorm"
)

// maxJSONBody JSON uçları için istek gövdesi üst sınırı. Global admin gövde
// sınırı (25MB) parmak izi (multipart) yüklemeleri içindir; saf JSON uçları çok
// daha küçük olmalı, aksi halde tek bir istekle bellek/DB şişirilebilir.
const maxJSONBody = 1 << 20 // 1 MiB

// decodeJSON istek gövdesini KATI biçimde çözer:
//   - Content-Type application/json olmalı (varsa) — yanlış tür reddedilir,
//   - gövde boyutu maxJSONBody ile sınırlanır (aşırı büyük payload reddi),
//   - gövde tek bir JSON değeri olmalı (arkasına çöp veri eklenemez).
//
// Girdi doğrulamasının ilk kapısıdır; sızma testinde gözlemlenen bozuk/aşırı
// büyük/çift gövdeli istekleri erken eler. Başarısızsa yanıtı yazar ve false
// döner.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt := strings.TrimSpace(strings.SplitN(ct, ";", 2)[0])
		if mt != "" && !strings.EqualFold(mt, "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, "Content-Type application/json olmalı")
			return false
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "istek gövdesi çok büyük")
			return false
		}
		writeError(w, http.StatusBadRequest, "geçersiz istek gövdesi")
		return false
	}
	// Tek JSON değeri bekle: gövdenin arkasına ikinci bir değer eklenemez.
	if dec.More() {
		writeError(w, http.StatusBadRequest, "istek gövdesinde fazladan veri")
		return false
	}
	return true
}

// Mutlak kaynak tavanları: bir modelin toplam kayıt sayısı bu değere ulaştıysa
// yeni oluşturma reddedilir. Rate-limit tek başına zamana yayılmış kötüye
// kullanımı durdurmaz; bu tavanlar sızma testinde gözlemlenen "binlerce çöp
// grup/politika" birikimini KALICI olarak engeller. Gerçek kullanım için
// fazlasıyla yüksek seçildi.
const (
	maxGroups       int64 = 1000
	maxPolicies     int64 = 2000
	maxUsers        int64 = 1000
	maxRoles        int64 = 200
	maxEnrollTokens int64 = 1000
)

// overResourceCap model için toplam kayıt sayısı max'a ulaştıysa true döner.
func overResourceCap(db *gorm.DB, model any, max int64) bool {
	var n int64
	if err := db.Model(model).Count(&n).Error; err != nil {
		// Sayım başarısızsa güvenli tarafta kal ve oluşturmayı engelleme;
		// çağıran DB hatasını kendi Create'inde zaten yakalar.
		return false
	}
	return n >= max
}
