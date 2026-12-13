// Под-хранилища refresh- и access-меты токенов (T-A6, split Storage).
package oidc

import (
	"sync"
	"time"
)

// refreshMetaStore — in-memory мета refresh-токенов: hex(tokenHash) → meta.
type refreshMetaStore struct {
	mu sync.Mutex
	m  map[string]*refreshMeta
}

func newRefreshMetaStore() *refreshMetaStore {
	return &refreshMetaStore{m: map[string]*refreshMeta{}}
}

func (r *refreshMetaStore) get(h string) (*refreshMeta, bool) {
	r.mu.Lock()
	m, ok := r.m[h]
	r.mu.Unlock()
	return m, ok
}

func (r *refreshMetaStore) put(h string, m *refreshMeta) {
	r.mu.Lock()
	r.m[h] = m
	r.mu.Unlock()
}

func (r *refreshMetaStore) putIfAbsent(h string, m *refreshMeta) *refreshMeta {
	r.mu.Lock()
	if cur, ok := r.m[h]; ok {
		r.mu.Unlock()
		return cur
	}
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
	for h, m := range r.m {
		if now.After(m.expiresAt) {
			delete(r.m, h)
		}
	}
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
	mu sync.Mutex
	m  map[string]*accessMeta
}

func newAccessMetaStore() *accessMetaStore {
	return &accessMetaStore{m: map[string]*accessMeta{}}
}

func (a *accessMetaStore) get(jti string) (*accessMeta, bool) {
	a.mu.Lock()
	m, ok := a.m[jti]
	a.mu.Unlock()
	return m, ok
}

func (a *accessMetaStore) put(jti string, m *accessMeta) {
	a.mu.Lock()
	a.m[jti] = m
	a.mu.Unlock()
}

func (a *accessMetaStore) putIfAbsent(jti string, m *accessMeta) *accessMeta {
	a.mu.Lock()
	if cur, ok := a.m[jti]; ok {
		a.mu.Unlock()
		return cur
	}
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
	for jti, m := range a.m {
		if now.After(m.expiresAt) {
			delete(a.m, jti)
		}
	}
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
