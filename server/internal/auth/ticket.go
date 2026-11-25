package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// TicketTTL SSE bileti ömrü; bilet URL'de (log/geçmişe düşebilir) taşındığından kısa ve tek kullanımlıktır.
const TicketTTL = 30 * time.Second

type ticketEntry struct {
	userID string
	exp    time.Time
}

// TicketStore opak, kullanıcıya bağlı, tek kullanımlık kısa ömürlü biletler.
// shortcut: bellek içi (tek sunucu süreci; broker da in-process), çok örneğe geçilirse Redis GETDEL.
type TicketStore struct {
	mu  sync.Mutex
	m   map[string]ticketEntry
	now func() time.Time
}

func NewTicketStore() *TicketStore {
	return &TicketStore{m: map[string]ticketEntry{}, now: time.Now}
}

// Issue kullanıcı için yeni bilet üretir.
func (s *TicketStore) Issue(userID string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	t := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, e := range s.m { // süresi dolanları temizle
		if now.After(e.exp) {
			delete(s.m, k)
		}
	}
	s.m[t] = ticketEntry{userID, now.Add(TicketTTL)}
	return t
}

// Redeem bileti tüketir (başarılı ya da süresi dolmuş, ikinci kullanım hep başarısız).
func (s *TicketStore) Redeem(t string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[t]
	delete(s.m, t)
	if !ok || s.now().After(e.exp) {
		return "", false
	}
	return e.userID, true
}
