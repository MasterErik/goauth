// Под-хранилище pending-авторизаций и выдаанных кодов (T-A6, split Storage).
//
// pending и codes живут под ОДНИМ mutex: операция DeleteAuthRequest удаляет
// запись из pending и её код из codes атомарно, а ленивая чистка codes
// консистентна с pending («код без pending — мусор») — это единственная пара
// карт, пересечение которой обязано быть под общим локом.
package oidc

import (
	"encoding/hex"
	"sync"
	"time"
)

// authReqStore — in-memory pending-авторизации + связь хэш-кода→requestID.
type authReqStore struct {
	mu      sync.Mutex
	pending map[string]*authRequestState
	codes   map[string]string // hex(codeHash) -> requestID
}

func newAuthReqStore() *authReqStore {
	return &authReqStore{
		pending: map[string]*authRequestState{},
		codes:   map[string]string{},
	}
}

// add регистрирует новую pending-авторизацию.
func (a *authReqStore) add(st *authRequestState) {
	a.mu.Lock()
	a.pending[st.id] = st
	a.mu.Unlock()
}

// removeForRollback откатывает регистрацию при ошибке персистенции.
func (a *authReqStore) removeForRollback(id string) {
	a.mu.Lock()
	delete(a.pending, id)
	a.mu.Unlock()
}

// get возвращает pending из памяти без TTL-проверки.
func (a *authReqStore) get(id string) (*authRequestState, bool) {
	a.mu.Lock()
	st, ok := a.pending[id]
	a.mu.Unlock()
	return st, ok
}

// lookup ищет pending только в памяти; истёкшая запись лениво удаляется
// (lookupPending-семантика, без тикеров).
func (a *authReqStore) lookup(id string, now time.Time, ttl time.Duration) (*authRequestState, error) {
	a.mu.Lock()
	st, ok := a.pending[id]
	if !ok {
		a.mu.Unlock()
		return nil, ErrRequestNotFound
	}
	if now.After(st.createdAt.Add(ttl)) {
		delete(a.pending, id)
		a.mu.Unlock()
		return nil, ErrRequestNotFound
	}
	a.mu.Unlock()
	return st, nil
}

// putIfAbsent кэширует гидратированную из БД запись, если её ещё нет.
func (a *authReqStore) putIfAbsent(st *authRequestState) *authRequestState {
	a.mu.Lock()
	if cur, ok := a.pending[st.id]; ok {
		a.mu.Unlock()
		return cur
	}
	a.pending[st.id] = st
	a.mu.Unlock()
	return st
}

// putCode связывает хэш выданного кода с requestID.
func (a *authReqStore) putCode(h, requestID string) {
	a.mu.Lock()
	a.codes[h] = requestID
	a.mu.Unlock()
}

// codeRequestID возвращает requestID по хэшу кода (память).
func (a *authReqStore) codeRequestID(h string) (string, bool) {
	a.mu.Lock()
	id, ok := a.codes[h]
	a.mu.Unlock()
	return id, ok
}

// delete удаляет pending и её код одной критической секцией (инвариант
// DeleteAuthRequest: codes не переживают удалённый pending).
func (a *authReqStore) delete(id string) bool {
	a.mu.Lock()
	st, ok := a.pending[id]
	if !ok {
		a.mu.Unlock()
		return false
	}
	delete(a.pending, id)
	if st.codeHash != nil {
		delete(a.codes, hex.EncodeToString(st.codeHash))
	}
	a.mu.Unlock()
	return true
}

// purgeExpired лениво чистит истёкшие pending и осиротевшие codes.
func (a *authReqStore) purgeExpired(now time.Time, ttl time.Duration) {
	a.mu.Lock()
	for id, st := range a.pending {
		if now.After(st.createdAt.Add(ttl)) {
			delete(a.pending, id)
		}
	}
	for h, id := range a.codes {
		if _, ok := a.pending[id]; !ok {
			delete(a.codes, h)
		}
	}
	a.mu.Unlock()
}
