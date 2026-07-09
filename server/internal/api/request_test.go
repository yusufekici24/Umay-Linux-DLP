package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func decodeInto(body, contentType string) (bool, int) {
	r := httptest.NewRequest("POST", "/api/v1/groups", strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	var dst struct {
		Name string `json:"name"`
	}
	ok := decodeJSON(w, r, &dst)
	return ok, w.Code
}

func TestDecodeJSON(t *testing.T) {
	// Geçerli JSON + doğru Content-Type.
	if ok, _ := decodeInto(`{"name":"x"}`, "application/json"); !ok {
		t.Error("geçerli JSON kabul edilmeli")
	}
	// Content-Type yoksa yine kabul (curl vb.).
	if ok, _ := decodeInto(`{"name":"x"}`, ""); !ok {
		t.Error("Content-Type olmadan geçerli JSON kabul edilmeli")
	}
	// Charset ekli application/json kabul.
	if ok, _ := decodeInto(`{"name":"x"}`, "application/json; charset=utf-8"); !ok {
		t.Error("charset ekli application/json kabul edilmeli")
	}
	// Yanlış Content-Type reddedilmeli (415).
	if ok, code := decodeInto(`{"name":"x"}`, "text/plain"); ok || code != 415 {
		t.Errorf("text/plain reddedilmeli: ok=%v code=%d", ok, code)
	}
	// Gövde sonrası fazladan veri reddedilmeli.
	if ok, code := decodeInto(`{"name":"x"}{"name":"y"}`, "application/json"); ok || code != 400 {
		t.Errorf("fazladan veri reddedilmeli: ok=%v code=%d", ok, code)
	}
	// Bozuk JSON reddedilmeli.
	if ok, code := decodeInto(`{"name":`, "application/json"); ok || code != 400 {
		t.Errorf("bozuk JSON reddedilmeli: ok=%v code=%d", ok, code)
	}
}

func TestDecodeJSON_TooLarge(t *testing.T) {
	big := `{"name":"` + strings.Repeat("a", (1<<20)+10) + `"}`
	if ok, code := decodeInto(big, "application/json"); ok || code != 413 {
		t.Errorf("aşırı büyük gövde reddedilmeli: ok=%v code=%d", ok, code)
	}
}
