// Под-хранилище tombstone'ов погашенных auth-кодов (T-A6, split Storage).
package oidc

import (
	"sync"
	"time"
)

// usedCodeStore — in-memory tombstones: hex(codeHash) → usedCode.
// Собственный mutex; перекрёстных операций, требующих общего лока с другими
// под-хранилищами, нет (см. таблицу lock-ordering в storage.go).
type usedCodeStore struct {
	mu sync.Mutex
	m  map[string]usedCode
}

func newUsedCodeStore() *usedCodeStore {
	return &usedCodeStore{m: map[string]usedCode{}}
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
func (u *usedCodeStore) put(h string, v usedCode) {
	u.mu.Lock()
	u.m[h] = v
	u.mu.Unlock()
}

// purgeExpired лениво чистит истёкшие tombstones.
func (u *usedCodeStore) purgeExpired(now time.Time) {
	u.mu.Lock()
	for h, v := range u.m {
		if now.After(v.expiresAt) {
			delete(u.m, h)
		}
	}
	u.mu.Unlock()
}
