package api

import (
	"net/http"
	"strconv"

	"github.com/linuxdlp/server/internal/search"
)

type SearchHandler struct {
	client *search.Client
}

func NewSearchHandler(client *search.Client) *SearchHandler {
	return &SearchHandler{client: client}
}

func (h *SearchHandler) Search(w http.ResponseWriter, r *http.Request) {
	// Sorgu OpenSearch multi_match'e metin olarak gider (SQL/DSL enjeksiyonu
	// değil); yine de kontrol karakterlerini ayıklayıp uzunluğu sınırlayarak
	// aşırı büyük/bozuk sorguları ve kaynak tüketimini engelliyoruz.
	q := sanitizeSearch(r.URL.Query().Get("q"), 256)
	if q == "" {
		writeError(w, http.StatusBadRequest, "arama sorgusu gerekli")
		return
	}

	from := 0
	size := 20
	if f := r.URL.Query().Get("from"); f != "" {
		if n, err := strconv.Atoi(f); err == nil && n >= 0 {
			from = n
		}
	}
	if s := r.URL.Query().Get("size"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 100 {
			size = n
		}
	}

	results, err := h.client.Search(r.Context(), q, from, size)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "arama hatası")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
		"count":   len(results),
		"from":    from,
		"size":    size,
	})
}
