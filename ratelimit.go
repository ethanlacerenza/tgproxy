// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"context"
	"math"
	"sync"
	"time"
)

// Limiter is an in-memory token bucket per key (IP, bot, session).
// Idle keys are removed periodically.
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	buckets map[string]*bucket
	maxKeys int
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perSecond float64, burst int) *Limiter {
	if burst < 1 {
		burst = 1
	}
	return &Limiter{rate: perSecond, burst: float64(burst), buckets: map[string]*bucket{}, maxKeys: 100000}
}

// Allow takes one token. When none is left it returns how long to wait.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	if l == nil || l.rate <= 0 {
		return true, 0
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= l.maxKeys {
			// protection against unbounded key creation: start over
			l.buckets = map[string]*bucket{}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	return false, wait
}

func (l *Limiter) cleanupLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			l.mu.Lock()
			for k, b := range l.buckets {
				// full for more than a minute: no need to keep it
				if now.Sub(b.last) > time.Minute && b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
					delete(l.buckets, k)
				}
			}
			l.mu.Unlock()
		}
	}
}

// Penalty counts negative events (invalid tokens) per key within a window
// and temporarily bans keys that exceed the threshold.
type Penalty struct {
	mu        sync.Mutex
	window    time.Duration
	threshold int
	banFor    time.Duration
	hits      map[string][]time.Time
	banned    map[string]time.Time
}

func newPenalty(window time.Duration, threshold int, banFor time.Duration) *Penalty {
	return &Penalty{window: window, threshold: threshold, banFor: banFor,
		hits: map[string][]time.Time{}, banned: map[string]time.Time{}}
}

func (p *Penalty) Banned(key string) (bool, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.banned[key]
	if !ok {
		return false, 0
	}
	if d := time.Until(until); d > 0 {
		return true, d
	}
	delete(p.banned, key)
	return false, 0
}

// Hit records an event. It returns true if the key has just been banned.
func (p *Penalty) Hit(key string) bool {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.hits) > 50000 {
		p.hits = map[string][]time.Time{}
	}
	list := p.hits[key][:0:0]
	for _, t := range p.hits[key] {
		if now.Sub(t) < p.window {
			list = append(list, t)
		}
	}
	list = append(list, now)
	p.hits[key] = list
	if len(list) >= p.threshold {
		p.banned[key] = now.Add(p.banFor)
		delete(p.hits, key)
		return true
	}
	return false
}

func (p *Penalty) cleanupLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			p.mu.Lock()
			for k, list := range p.hits {
				if len(list) == 0 || now.Sub(list[len(list)-1]) > p.window {
					delete(p.hits, k)
				}
			}
			for k, until := range p.banned {
				if now.After(until) {
					delete(p.banned, k)
				}
			}
			p.mu.Unlock()
		}
	}
}

// ByteSemaphore caps the request-body bytes held in memory at the same time,
// so many parallel uploads cannot exhaust RAM.
type ByteSemaphore struct {
	mu    sync.Mutex
	max   int64
	inUse int64
}

func (s *ByteSemaphore) TryAcquire(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inUse+n > s.max {
		return false
	}
	s.inUse += n
	return true
}

func (s *ByteSemaphore) Release(n int64) {
	s.mu.Lock()
	s.inUse -= n
	if s.inUse < 0 {
		s.inUse = 0
	}
	s.mu.Unlock()
}
