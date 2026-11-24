package worker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type call struct{ op, key string }

type fakeStore struct {
	calls  []call
	failOp string
	zadded []redis.Z
	pushed map[string][]string
}

func (f *fakeStore) rec(op, key string) error {
	f.calls = append(f.calls, call{op, key})
	if f.failOp == op {
		return errors.New("redis kapalı")
	}
	return nil
}

func (f *fakeStore) LPush(ctx context.Context, key string, v ...interface{}) *redis.IntCmd {
	c := redis.NewIntCmd(ctx)
	if err := f.rec("LPush", key); err != nil {
		c.SetErr(err)
		return c
	}
	if f.pushed == nil {
		f.pushed = map[string][]string{}
	}
	f.pushed[key] = append(f.pushed[key], string(v[0].([]byte)))
	return c
}

func (f *fakeStore) LRem(ctx context.Context, key string, n int64, v interface{}) *redis.IntCmd {
	c := redis.NewIntCmd(ctx)
	if err := f.rec("LRem", key); err != nil {
		c.SetErr(err)
	}
	return c
}

func (f *fakeStore) ZAdd(ctx context.Context, key string, m ...redis.Z) *redis.IntCmd {
	c := redis.NewIntCmd(ctx)
	if err := f.rec("ZAdd", key); err != nil {
		c.SetErr(err)
		return c
	}
	f.zadded = append(f.zadded, m...)
	return c
}

func (f *fakeStore) did(op string) bool {
	for _, c := range f.calls {
		if c.op == op {
			return true
		}
	}
	return false
}

func TestSettleEvent_LPushHatasindaLRemYok(t *testing.T) {
	f := &fakeStore{failOp: "LPush"}
	if err := settleEvent(context.Background(), f, "p", "x", EventQueueKey, []byte("y")); err == nil {
		t.Fatal("hata bekleniyordu")
	}
	if f.did("LRem") {
		t.Fatal("LPush başarısızken LRem çalıştı: olay kaybolur")
	}
}

func TestSettleEvent_BasariVeRetry(t *testing.T) {
	f := &fakeStore{}
	if err := settleEvent(context.Background(), f, "p", "x", DeadLetterKey, []byte("y")); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || f.calls[0].op != "LPush" || f.calls[1].op != "LRem" {
		t.Fatalf("sıra yanlış: %v", f.calls)
	}
	f = &fakeStore{}
	_ = settleEvent(context.Background(), f, "p", "x", "", nil)
	if f.did("LPush") || !f.did("LRem") {
		t.Fatalf("başarıda yalnızca LRem beklenir: %v", f.calls)
	}
}

func TestFailAlert_RetryDanDeadLettera(t *testing.T) {
	p := &Pool{}
	m := &Metrics{}
	now := time.Unix(1000, 0)
	payload := `{"alert_id":"a1","event_id":"e1"}`

	f := &fakeStore{}
	if err := p.failAlert(context.Background(), f, payload, m, now); err != nil {
		t.Fatal(err)
	}
	if len(f.zadded) != 1 || f.zadded[0].Score != float64(now.Add(indexRetryBaseWait).Unix()) {
		t.Fatalf("retry ZSET'ine alınmadı: %v", f.zadded)
	}
	if !f.did("LRem") || m.AlertRetried.Load() != 1 {
		t.Fatal("processing'den silinmedi / metrik yok")
	}

	// Son denemede dead-letter.
	f = &fakeStore{}
	last := `{"alert_id":"a1","event_id":"e1","attempts":"4"}`
	if err := p.failAlert(context.Background(), f, last, m, now); err != nil {
		t.Fatal(err)
	}
	if len(f.pushed[AlertDeadKey]) != 1 || len(f.zadded) != 0 || m.AlertDeadLetter.Load() != 1 {
		t.Fatalf("dead-letter'a düşmedi: %v", f.pushed)
	}

	// Yazma başarısızsa LRem yok.
	f = &fakeStore{failOp: "ZAdd"}
	if err := p.failAlert(context.Background(), f, payload, m, now); err == nil || f.did("LRem") {
		t.Fatal("ZAdd hatasında LRem çalışmamalı")
	}
}
