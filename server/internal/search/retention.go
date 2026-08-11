package search

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Saklama süresi dolan belgelerin arama indeksinden silinmesi.
//
// Saklama süpürücüsü eskiden yalnızca PostgreSQL'den siliyordu; OpenSearch
// indeksi büyümeye devam ediyordu. Bunun iki sonucu vardı: (1) imha edilmiş
// sayılan olaylara Arama ekranından erişilebiliyordu (ISO 27001 A.5.33),
// (2) shard gereksiz şişiyordu. Artık aynı kesim tarihi indekse de uygulanır.
const (
	// deleteBatchSize tek bir _delete_by_query çağrısının silebileceği en fazla
	// belge. Süpürme, PostgreSQL tarafındaki batch mantığıyla aynı sebeple
	// bölünür: uzun süren tek bir istek küme üzerinde baskı yaratır.
	deleteBatchSize = 50000
	// deleteMaxRounds tur sınırı — beklenmedik bir durumda (ör. silinen belge
	// sayısının hep batch'e eşit gelmesi) sonsuz döngüyü engeller.
	deleteMaxRounds = 40
	// deleteTimeout tek turun üst sınırı. Normal HTTP istemcisinin 10 sn'lik
	// timeout'u toplu silme için yetersizdir; bu çağrılar slowClient kullanır.
	deleteTimeout = 4 * time.Minute
)

type deleteByQueryResult struct {
	Deleted          int64 `json:"deleted"`
	VersionConflicts int64 `json:"version_conflicts"`
	Failures         []any `json:"failures"`
	TimedOut         bool  `json:"timed_out"`
}

// DeleteOlderThan cutoff tarihinden ESKİ belgeleri indeksten siler ve silinen
// belge sayısını döndürür.
//
// Güvenlik önlemleri:
//   - cutoff gelecekte veya sıfır ise işlem yapılmaz (yanlış ayar tüm indeksi
//     silemesin).
//   - Sorgu yalnızca yapılandırılmış indekse ve yalnızca @timestamp alanına
//     uygulanır; PostgreSQL tarafındaki kesim tarihiyle birebir aynıdır.
//   - conflicts=proceed: silme sırasında aynı belgeye yazma gelirse tur
//     tamamen iptal olmaz, çakışan belge bir sonraki turda silinir.
func (c *Client) DeleteOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	if cutoff.IsZero() || !cutoff.Before(time.Now().UTC()) {
		return 0, fmt.Errorf("geçersiz saklama kesim tarihi: %s", cutoff)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	body, err := json.Marshal(map[string]any{
		"query": map[string]any{
			"range": map[string]any{
				"@timestamp": map[string]any{"lt": cutoff.UTC().Format(time.RFC3339)},
			},
		},
	})
	if err != nil {
		return 0, err
	}

	var total int64
	for round := 0; round < deleteMaxRounds; round++ {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		res, err := c.deleteByQueryOnce(ctx, body)
		if err != nil {
			return total, err
		}
		total += res.Deleted
		// Batch'ten az silindiyse süresi dolan belge kalmadı.
		if res.Deleted < deleteBatchSize {
			return total, nil
		}
	}
	return total, nil
}

func (c *Client) deleteByQueryOnce(ctx context.Context, body []byte) (deleteByQueryResult, error) {
	var out deleteByQueryResult

	rctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	url := fmt.Sprintf("%s/%s/_delete_by_query?conflicts=proceed&refresh=false&max_docs=%d",
		c.cfg.URL, c.cfg.Index, deleteBatchSize)
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.Username != "" {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	}

	resp, err := c.slowClient.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()

	// İndeks henüz yoksa silinecek bir şey de yok.
	if resp.StatusCode == http.StatusNotFound {
		return out, nil
	}
	if resp.StatusCode >= 400 {
		return out, fmt.Errorf("OpenSearch silme hatası: HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}
