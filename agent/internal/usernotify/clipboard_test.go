package usernotify

import (
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestClipboardRunSendsOnlyChanges(t *testing.T) {
	seq := make(chan string, 8)
	for _, s := range []string{"a", "a", "", "b", "b"} {
		seq <- s
	}
	r := &clipboardReader{interval: time.Millisecond, read: func() string {
		select {
		case s := <-seq:
			return s
		default:
			return "b"
		}
	}}
	stop := make(chan struct{})
	got := make(chan string, 8)
	go r.run(zerolog.Nop(), stop, func(s string) { got <- s })
	var out []string
	timeout := time.After(2 * time.Second)
	for len(out) < 2 {
		select {
		case s := <-got:
			out = append(out, s)
		case <-timeout:
			t.Fatalf("yetersiz: %v", out)
		}
	}
	time.Sleep(20 * time.Millisecond)
	close(stop)
	if out[0] != "a" || out[1] != "b" || len(got) != 0 {
		t.Fatalf("beklenen [a b], gelen %v (+%d)", out, len(got))
	}
}
