// Под-хранилища refresh- и access-меты токенов (T-A6, split Storage).
package oidc

import (
	"sync"
	"time"
)

// Верхние пределы in-memory кэшей меты refresh- и access-токенов.
const (
	maxRefreshMeta = 2048
	maxAccessMeta  = 4096
)

// refreshMetaStore — in-memory мета refresh-токенов: hex(tokenHash) → meta.
type refreshMetaStore struct {
	mu         sync.Mutex
	m          map[string]*refreshMeta
	maxEntries int
}

func newRefreshMetaStore() *refreshMetaStore {
	return &refreshMetaStore{
		m:          map[string]*refreshMeta{},
		maxEntries: maxRefreshMeta,
	}
}

func (r *refreshMetaStore) limit() int {
	if r.maxEntries > 0 {
		return r.maxEntries
	}
	return maxRefreshMeta
}

func (r *refreshMetaStore) purgeExpiredLocked(now time.Time) {
	for h, m := range r.m {
		if now.After(m.expiresAt) {
			delete(r.m, h)
		}
	}
}

func (r *refreshMetaStore) evictToCapacityLocked(now time.Time) {
	limit := r.limit()
	if len(r.m) < limit {
		return
	}
	r.purgeExpiredLocked(now)
	for len(r.m) >= limit {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for h, m := range r.m {
			if first || m.expiresAt.Before(oldestExp) {
				oldestKey = h
				oldestExp = m.expiresAt
				first = false
			}
		}
		if first {
			break
		}
		delete(r.m, oldestKey)
	}
}

func (r *refreshMetaStore) get(h string) (*refreshMeta, bool) {
	r.mu.Lock()
	m, ok := r.m[h]
	r.mu.Unlock()
	return m, ok
}

func (r *refreshMetaStore) put(h string, m *refreshMeta, now time.Time) {
	r.mu.Lock()
	if _, exists := r.m[h]; !exists {
		r.evictToCapacityLocked(now)
	}
	r.m[h] = m
	r.mu.Unlock()
}

func (r *refreshMetaStore) putIfAbsent(h string, m *refreshMeta, now time.Time) *refreshMeta {
	r.mu.Lock()
	if cur, ok := r.m[h]; ok {
		r.mu.Unlock()
		return cur
	}
	r.evictToCapacityLocked(now)
	r.m[h] = m
	r.mu.Unlock()
	return m
}

func (r *refreshMetaStore) delete(h string) {
	r.mu.Lock()
	delete(r.m, h)
	r.mu.Unlock()
}

// purgeExpired лениво чистит истёкшую мету.
func (r *refreshMetaStore) purgeExpired(now time.Time) {
	r.mu.Lock()
	r.purgeExpiredLocked(now)
	r.mu.Unlock()
}

// purgeFamily чистит всю мету refresh-семьи (отзыв семьи).
func (r *refreshMetaStore) purgeFamily(familyID string) {
	r.mu.Lock()
	for h, m := range r.m {
		if m.familyID == familyID {
			delete(r.m, h)
		}
	}
	r.mu.Unlock()
}

// purgeSubject чистит мету пользователя (TerminateSession).
func (r *refreshMetaStore) purgeSubject(subject string) {
	r.mu.Lock()
	for h, m := range r.m {
		if m.subject == subject {
			delete(r.m, h)
		}
	}
	r.mu.Unlock()
}

// accessMetaStore — in-memory мета access-токенов: jti → meta.
type accessMetaStore struct {
	mu         sync.Mutex
	m          map[string]*accessMeta
	maxEntries int
}

func newAccessMetaStore() *accessMetaStore {
	return &accessMetaStore{
		m:          map[string]*accessMeta{},
		maxEntries: maxAccessMeta,
	}
}

func (a *accessMetaStore) limit() int {
	if a.maxEntries > 0 {
		return a.maxEntries
	}
	return maxAccessMeta
}

func (a *accessMetaStore) purgeExpiredLocked(now time.Time) {
	for jti, m := range a.m {
		if now.After(m.expiresAt) {
			delete(a.m, jti)
		}
	}
}

func (a *accessMetaStore) evictToCapacityLocked(now time.Time) {
	limit := a.limit()
	if len(a.m) < limit {
		return
	}
	a.purgeExpiredLocked(now)
	for len(a.m) >= limit {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for jti, m := range a.m {
			if first || m.expiresAt.Before(oldestExp) {
				oldestKey = jti
				oldestExp = m.expiresAt
				first = false
			}
		}
		if first {
			break
		}
		delete(a.m, oldestKey)
	}
}

func (a *accessMetaStore) get(jti string) (*accessMeta, bool) {
	a.mu.Lock()
	m, ok := a.m[jti]
	a.mu.Unlock()
	return m, ok
}

func (a *accessMetaStore) put(jti string, m *accessMeta, now time.Time) {
	a.mu.Lock()
	if _, exists := a.m[jti]; !exists {
		a.evictToCapacityLocked(now)
	}
	a.m[jti] = m
	a.mu.Unlock()
}

func (a *accessMetaStore) putIfAbsent(jti string, m *accessMeta, now time.Time) *accessMeta {
	a.mu.Lock()
	if cur, ok := a.m[jti]; ok {
		a.mu.Unlock()
		return cur
	}
	a.evictToCapacityLocked(now)
	a.m[jti] = m
	a.mu.Unlock()
	return m
}

func (a *accessMetaStore) delete(jti string) {
	a.mu.Lock()
	delete(a.m, jti)
	a.mu.Unlock()
}

// purgeExpired лениво чистит истёкшую мету.
func (a *accessMetaStore) purgeExpired(now time.Time) {
	a.mu.Lock()
	a.purgeExpiredLocked(now)
	a.mu.Unlock()
}

// purgeSubject чистит мету пользователя (TerminateSession).
func (a *accessMetaStore) purgeSubject(subject string) {
	a.mu.Lock()
	for jti, m := range a.m {
		if m.subject == subject {
			delete(a.m, jti)
		}
	}
	a.mu.Unlock()
}
