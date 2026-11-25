package policy

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

type Engine struct {
	mu        sync.RWMutex
	policy    apitypes.Policy
	compiled  map[string]*regexp.Regexp
	rules     map[string]apitypes.PolicyRule
	cachePath string
	cacheKey  []byte // AES-256 anahtarı; boşsa cache düz JSON yazılır
}

// New, politika motorunu oluşturur. cacheKeyFile verilirse (ajan özel anahtarı)
// disk cache AES-256-GCM ile şifrelenir; boşsa düz JSON kullanılır (geriye
// dönük uyumlu).
func New(cachePath string, cacheKeyFile string) *Engine {
	e := &Engine{cachePath: cachePath}
	if cacheKeyFile != "" {
		e.cacheKey = deriveCacheKeyFromFile(cacheKeyFile)
	}
	e.loadFromDisk()
	return e
}

func (e *Engine) Update(p apitypes.Policy) {
	compiled := make(map[string]*regexp.Regexp, len(p.Rules))
	rules := make(map[string]apitypes.PolicyRule, len(p.Rules))
	for _, rule := range p.Rules {
		if rule.Pattern == "" {
			continue
		}
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			log.Warn().Str("rule_id", rule.ID).Str("pattern", rule.Pattern).Err(err).Msg("geçersiz regex pattern")
			continue
		}
		compiled[rule.ID] = re
		rules[rule.ID] = rule
	}

	e.mu.Lock()
	e.policy = p
	e.compiled = compiled
	e.rules = rules
	e.mu.Unlock()

	e.saveToDisk(p)
	log.Info().Int("version", p.Version).Int("rules", len(p.Rules)).Msg("politika güncellendi")
}

func (e *Engine) Evaluate(eventType apitypes.EventType, content string) (apitypes.Action, string, *apitypes.PolicyRule) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, rule := range e.policy.Rules {
		if rule.Type != eventType {
			continue
		}
		re, ok := e.compiled[rule.ID]
		if !ok {
			continue
		}
		if re.MatchString(content) {
			r := rule
			return r.Action, r.ID, &r
		}
	}
	return apitypes.ActionLog, "", nil
}

func (e *Engine) IsExcluded(path, content string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, exc := range e.policy.Exclusions {
		switch exc.Type {
		case "path":
			if strings.HasPrefix(path, exc.Value) {
				return true
			}
		case "pattern":
			if re, err := regexp.Compile(exc.Value); err == nil {
				if re.MatchString(path) || re.MatchString(content) {
					return true
				}
			}
		case "process":
			if strings.EqualFold(path, exc.Value) {
				return true
			}
		}
	}
	return false
}

// USBControl güncel USB denetim ayarının kopyasını döndürür (yoksa mode "off").
func (e *Engine) USBControl() apitypes.USBControl {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.policy.USBControl == nil {
		return apitypes.USBControl{Mode: apitypes.USBModeOff}
	}
	c := *e.policy.USBControl
	c.Allowlist = append([]apitypes.USBAllowEntry(nil), c.Allowlist...)
	return c
}

func (e *Engine) Version() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy.Version
}

type PolicyStats struct {
	Version         int `json:"version"`
	RulesCount      int `json:"rules_count"`
	ExclusionsCount int `json:"exclusions_count"`
}

func (e *Engine) Stats() PolicyStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return PolicyStats{
		Version:         e.policy.Version,
		RulesCount:      len(e.policy.Rules),
		ExclusionsCount: len(e.policy.Exclusions),
	}
}

func (e *Engine) saveToDisk(p apitypes.Policy) {
	if e.cachePath == "" {
		return
	}
	data, err := json.Marshal(p)
	if err != nil {
		log.Error().Err(err).Msg("politika serialize hatası")
		return
	}
	// Anahtar varsa cache'i AES-256-GCM ile şifrele.
	if len(e.cacheKey) == 32 {
		if sealed, serr := sealCache(e.cacheKey, data); serr == nil {
			data = sealed
		} else {
			log.Warn().Err(serr).Msg("politika cache şifrelenemedi, düz yazılıyor")
		}
	}
	if err := os.WriteFile(e.cachePath, data, 0600); err != nil {
		log.Error().Err(err).Msg("politika diske kaydedilemedi")
	}
}

func (e *Engine) loadFromDisk() {
	if e.cachePath == "" {
		return
	}
	data, err := os.ReadFile(e.cachePath)
	if err != nil {
		return
	}
	// Şifreli cache ise çöz; düz JSON ise (legacy) olduğu gibi kullan.
	if hasCacheMagic(data) {
		if len(e.cacheKey) != 32 {
			log.Warn().Msg("şifreli politika cache var ama anahtar yok, sunucudan yeniden çekilecek")
			return
		}
		opened, oerr := openCache(e.cacheKey, data)
		if oerr != nil {
			log.Warn().Err(oerr).Msg("politika cache çözülemedi (anahtar değişmiş olabilir), sunucudan yeniden çekilecek")
			return
		}
		data = opened
	}
	var p apitypes.Policy
	if err := json.Unmarshal(data, &p); err != nil {
		log.Warn().Err(err).Msg("disk politikası okunamadı")
		return
	}
	e.Update(p)
	log.Info().Int("version", p.Version).Msg("politika diskten yüklendi")
}
