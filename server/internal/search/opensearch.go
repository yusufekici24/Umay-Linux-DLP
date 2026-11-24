package search

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/linuxdlp/server/internal/db/models"
	"github.com/rs/zerolog/log"
)

type Config struct {
	URL        string
	Username   string
	Password   string
	Index      string
	CACertPath string // güvenlik açık cluster için CA (HTTPS)
	Insecure   bool   // self-signed sertifika doğrulamasını atla
	// Shards/Replicas yalnızca indeks İLK oluşturulurken uygulanır; var olan
	// indeksin shard sayısı değiştirilemez (replika sayısı OpenSearch tarafında
	// elle güncellenebilir). Tek düğümlü kurulumda replika 0 doğru seçimdir,
	// çok düğümlü kümede 1 önerilir.
	Shards   int
	Replicas int
}

type Client struct {
	cfg        Config
	httpClient *http.Client
	// slowClient toplu silme gibi uzun sürebilen yönetim çağrıları için;
	// httpClient'ın 10 sn'lik timeout'u bunlara yetmez.
	slowClient *http.Client
}

func New(cfg Config) *Client {
	transport := &http.Transport{}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	if cfg.Insecure {
		log.Warn().Msg("OPENSEARCH_INSECURE=true: OpenSearch TLS sertifikası DOĞRULANMIYOR (ortadaki adam riski); yalnızca geçici/test için kullanın")
		tlsCfg.InsecureSkipVerify = true
	} else if cfg.CACertPath != "" {
		if pem, err := os.ReadFile(cfg.CACertPath); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tlsCfg.RootCAs = pool
			} else {
				log.Warn().Str("ca", cfg.CACertPath).Msg("OpenSearch CA sertifikası ayrıştırılamadı")
			}
		} else {
			log.Warn().Err(err).Str("ca", cfg.CACertPath).Msg("OpenSearch CA sertifikası okunamadı")
		}
	}
	transport.TLSClientConfig = tlsCfg

	if cfg.Shards < 1 {
		cfg.Shards = 1
	}
	if cfg.Replicas < 0 {
		cfg.Replicas = 0
	}

	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		},
		slowClient: &http.Client{
			Timeout:   5 * time.Minute,
			Transport: transport,
		},
	}
}

func (c *Client) Ping(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL+"/_cluster/health", nil)
	if err != nil {
		return err
	}
	if c.cfg.Username != "" {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("OpenSearch ping failed: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) IndexEvent(ctx context.Context, event models.Event) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var details map[string]string
	_ = json.Unmarshal(event.Details, &details)

	doc := map[string]any{
		"@timestamp": event.Timestamp.Format(time.RFC3339),
		"event_id":   event.ID,
		"agent_id":   event.AgentID,
		"type":       event.Type,
		"severity":   event.Severity,
		"details":    details,
		"created_at": event.CreatedAt.Format(time.RFC3339),
	}

	body, err := json.Marshal(doc)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/%s/_doc/%s", c.cfg.URL, c.cfg.Index, event.ID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.Username != "" {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("OpenSearch index isteği başarısız: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("OpenSearch index hatası: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) Search(ctx context.Context, query string, from, size int) ([]map[string]any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	searchBody := map[string]any{
		"from": from,
		"size": size,
		"query": map[string]any{
			"multi_match": map[string]any{
				"query":  query,
				"fields": []string{"type", "severity", "details.*"},
			},
		},
		"sort": []map[string]any{
			{"@timestamp": map[string]string{"order": "desc"}},
		},
	}

	body, _ := json.Marshal(searchBody)
	url := fmt.Sprintf("%s/%s/_search", c.cfg.URL, c.cfg.Index)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.Username != "" {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result struct {
		Hits struct {
			Hits []struct {
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	docs := make([]map[string]any, 0, len(result.Hits.Hits))
	for _, h := range result.Hits.Hits {
		docs = append(docs, h.Source)
	}
	return docs, nil
}

func (c *Client) CreateIndex(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	mapping := map[string]any{
		"mappings": map[string]any{
			"properties": map[string]any{
				"@timestamp": map[string]string{"type": "date"},
				"event_id":   map[string]string{"type": "keyword"},
				"agent_id":   map[string]string{"type": "keyword"},
				"type":       map[string]string{"type": "keyword"},
				"severity":   map[string]string{"type": "keyword"},
				"details":    map[string]string{"type": "object"},
			},
		},
		"settings": map[string]any{
			"number_of_shards":   c.cfg.Shards,
			"number_of_replicas": c.cfg.Replicas,
		},
	}

	body, _ := json.Marshal(mapping)
	url := fmt.Sprintf("%s/%s", c.cfg.URL, c.cfg.Index)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.Username != "" {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated || resp.StatusCode == 400 {

		log.Info().Str("index", c.cfg.Index).Msg("OpenSearch index hazır")
		return nil
	}
	return fmt.Errorf("index oluşturma hatası: HTTP %d", resp.StatusCode)
}
