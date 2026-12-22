// Под-хранилище tombstone'ов погашенных auth-кодов (T-A6, split Storage).
package oidc

import (
	"sync"
	"time"
)

// maxUsedCodes — верхний предел tombstone'ов погашенных кодов в памяти процесса.
const maxUsedCodes = 4096

// usedCodeStore — in-memory tombstones: hex(codeHash) → usedCode.
// Собственный mutex; перекрёстных операций, требующих общего лока с другими
// под-хранилищами, нет (см. таблицу lock-ordering в storage.go).
type usedCodeStore struct {
	mu         sync.Mutex
	m          map[string]usedCode
	maxEntries int
}

func newUsedCodeStore() *usedCodeStore {
	return &usedCodeStore{
		m:          map[string]usedCode{},
		maxEntries: maxUsedCodes,
	}
}

func (u *usedCodeStore) limit() int {
	if u.maxEntries > 0 {
		return u.maxEntries
	}
	return maxUsedCodes
}

func (u *usedCodeStore) purgeExpiredLocked(now time.Time) {
	for h, v := range u.m {
		if now.After(v.expiresAt) {
			delete(u.m, h)
		}
	}
}

func (u *usedCodeStore) evictToCapacityLocked(now time.Time) {
	limit := u.limit()
	if len(u.m) < limit {
		return
	}
	u.purgeExpiredLocked(now)
	for len(u.m) >= limit {
		var oldestKey string
		var oldestExp time.Time
		var oldestUsed time.Time
		first := true
		for h, v := range u.m {
			if first || v.expiresAt.Before(oldestExp) || (v.expiresAt.Equal(oldestExp) && v.usedAt.Before(oldestUsed)) {
				oldestKey = h
				oldestExp = v.expiresAt
				oldestUsed = v.usedAt
				first = false
			}
		}
		if first {
			break
		}
		delete(u.m, oldestKey)
	}
}

// get возвращает tombstone из памяти.
func (u *usedCodeStore) get(h string) (usedCode, bool) {
	u.mu.Lock()
	v, ok := u.m[h]
	u.mu.Unlock()
	return v, ok
}

// put записывает tombstone (перезапись допустима: повторное погашение кода
// обновляет семью — путь реконструкции после рестарта).
func (u *usedCodeStore) put(h string, v usedCode, now time.Time) {
	u.mu.Lock()
	if _, exists := u.m[h]; !exists {
		u.evictToCapacityLocked(now)
	}
	u.m[h] = v
	u.mu.Unlock()
}

// purgeExpired лениво чистит истёкшие tombstones.
func (u *usedCodeStore) purgeExpired(now time.Time) {
	u.mu.Lock()
	u.purgeExpiredLocked(now)
	u.mu.Unlock()
}
