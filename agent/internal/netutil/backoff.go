package netutil

import (
	"math/rand"
	"sync"
	"time"
)

type Backoff struct {
	Min    time.Duration
	Max    time.Duration
	Factor float64
	Jitter bool

	mu      sync.Mutex
	current time.Duration
}

func NewBackoff(min, max time.Duration) *Backoff {
	if min <= 0 {
		min = 15 * time.Second
	}
	if max < min {
		max = 15 * time.Minute
	}
	return &Backoff{Min: min, Max: max, Factor: 2.0, Jitter: true}
}

func (b *Backoff) Next() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.current == 0 {
		b.current = b.Min
	} else {
		next := time.Duration(float64(b.current) * b.Factor)
		if next > b.Max {
			next = b.Max
		}
		b.current = next
	}

	d := b.current
	if b.Jitter {

		delta := float64(d) * 0.2
		d = time.Duration(float64(d) - delta + rand.Float64()*2*delta)
	}
	return d
}

func (b *Backoff) Reset() {
	b.mu.Lock()
	b.current = 0
	b.mu.Unlock()
}

func (b *Backoff) Current() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.current == 0 {
		return b.Min
	}
	return b.current
}
