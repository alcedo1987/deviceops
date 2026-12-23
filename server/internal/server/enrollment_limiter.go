package server

import (
	"sync"
	"time"
)

type enrollmentLimiter struct {
	mu     sync.Mutex
	window time.Duration
	limits map[string]int
	hits   map[string][]time.Time
}

func newEnrollmentLimiter() *enrollmentLimiter {
	return &enrollmentLimiter{
		window: time.Minute,
		limits: map[string]int{
			"global": 120,
			"key":    30,
			"ip":     20,
		},
		hits: map[string][]time.Time{},
	}
}

func (l *enrollmentLimiter) allow(keyID, ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allowBucket("global", now) &&
		l.allowBucket("key:"+keyID, now) &&
		l.allowBucket("ip:"+ip, now)
}

func (l *enrollmentLimiter) allowBucket(bucket string, now time.Time) bool {
	limit := l.limits["global"]
	switch {
	case bucket == "global":
		limit = l.limits["global"]
	case len(bucket) >= 4 && bucket[:4] == "key:":
		limit = l.limits["key"]
	case len(bucket) >= 3 && bucket[:3] == "ip:":
		limit = l.limits["ip"]
	}
	cutoff := now.Add(-l.window)
	kept := l.hits[bucket][:0]
	for _, ts := range l.hits[bucket] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		l.hits[bucket] = kept
		return false
	}
	kept = append(kept, now)
	l.hits[bucket] = kept
	return true
}
