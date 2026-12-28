// Fake-хранилища для тестов oidc: одна структура реализует все
// store-интерфейсы, нужные broker и адаптеру. Refresh — честная
// family+grace семантика postgres (ротация, reuse после grace =
// отзыв семьи), auth codes — атомарное погашение удалением.
package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/mastererik/goauth/store"
)

type fakeMailer struct{}

func (fakeMailer) SendEmailConfirmation(ctx context.Context, to, actionURL string) error {
	return nil
}
func (fakeMailer) SendPasswordReset(ctx context.Context, to, actionURL string) error {
	return nil
}

type fakeRefresh struct {
	family     string
	userID     int64
	revoked    bool
	replaced   bool
	graceUntil time.Time
	expiresAt  time.Time
}

type fakeStore struct {
	mu sync.Mutex

	nextID  int64
	users   map[int64]store.User
	clients map[string]store.Client
	keys    []store.SigningKey

	sessions map[string]store.Session // hex(tokenHash) -> sess
	refresh  map[string]*fakeRefresh  // hex(tokenHash) -> rt
	codes    map[string]store.AuthCode
	states   map[string]store.EphemeralState

	emailToks map[string]int64 // hex(hash) -> userID
	backup    map[int64]map[string]bool
	totpFail  map[int64]int
	totpLock  map[int64]time.Time

	// runtime — персистентное состояние OP (этап 6): «рестарт» в тестах —
	// новый Storage поверх того же fakeStore.
	runtime map[string]store.RuntimeState // kind|key -> row

	// fedLinks — "provider:subject" -> userID (федеративная линковка).
	fedLinks map[string]int64

	refreshSeq int
	keyCreates int
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		users:     map[int64]store.User{},
		clients:   map[string]store.Client{},
		sessions:  map[string]store.Session{},
		refresh:   map[string]*fakeRefresh{},
		codes:     map[string]store.AuthCode{},
		states:    map[string]store.EphemeralState{},
		emailToks: map[string]int64{},
		backup:    map[int64]map[string]bool{},
		totpFail:  map[int64]int{},
		totpLock:  map[int64]time.Time{},
		runtime:   map[string]store.RuntimeState{},
		fedLinks:  map[string]int64{},
	}
}

// --- federated identities (тесты федеративного входа) -------------------------------

func (f *fakeStore) UserByFederatedIdentity(_ context.Context, provider, subject string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	userID, ok := f.fedLinks[provider+":"+subject]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	u, ok := f.users[userID]
	if !ok || u.DeletedAt != nil {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

func (f *fakeStore) LinkFederatedIdentity(_ context.Context, userID int64, provider, subject string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[userID]; !ok {
		return store.ErrNotFound
	}
	if f.fedLinks == nil {
		f.fedLinks = map[string]int64{}
	}
	f.fedLinks[provider+":"+subject] = userID
	return nil
}

func fakeRandToken(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// --- users ---

func (f *fakeStore) CreateUser(_ context.Context, u store.NewUser) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ex := range f.users {
		if u.EmailNormalized != "" && ex.DeletedAt == nil && ex.EmailNormalized != nil && *ex.EmailNormalized == u.EmailNormalized {
			return store.User{}, store.ErrEmailExists
		}
	}
	f.nextID++
	var emailPtr *string
	if u.EmailNormalized != "" {
		email := u.EmailNormalized
		emailPtr = &email
	}
	var phc *string
	if u.PasswordHash != "" {
		h := u.PasswordHash
		phc = &h
	}
	user := store.User{
		ID: f.nextID, Sub: fmt.Sprintf("sub-%d-%s", f.nextID, fakeRandToken("")),
		EmailNormalized: emailPtr, PasswordHash: phc,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	f.users[user.ID] = user
	return user, nil
}

func (f *fakeStore) addUserDirect(u store.User) store.User {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u.ID == 0 {
		f.nextID++
		u.ID = f.nextID
	}
	if u.Sub == "" {
		u.Sub = fmt.Sprintf("sub-%d", u.ID)
	}
	f.users[u.ID] = u
	return u
}

func (f *fakeStore) UserByEmail(_ context.Context, email string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.DeletedAt == nil && u.EmailNormalized != nil && *u.EmailNormalized == email {
			return u, nil
		}
	}
	return store.User{}, store.ErrNotFound
}

func (f *fakeStore) UserBySub(_ context.Context, sub string) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.DeletedAt == nil && u.Sub == sub {
			return u, nil
		}
	}
	return store.User{}, store.ErrNotFound
}

func (f *fakeStore) UserByID(_ context.Context, userID int64) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok || u.DeletedAt != nil {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

func (f *fakeStore) SetEmailVerified(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.EmailVerified = true
	f.users[userID] = u
	return nil
}

func (f *fakeStore) UpdatePasswordHash(_ context.Context, userID int64, phc string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.PasswordHash = &phc
	f.users[userID] = u
	return nil
}

func (f *fakeStore) SoftDeleteUser(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	now := time.Now()
	u.DeletedAt = &now
	f.users[userID] = u
	return nil
}

// --- clients ---

func (f *fakeStore) ClientByID(_ context.Context, clientID string) (store.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clients[clientID]
	if !ok {
		return store.Client{}, store.ErrNotFound
	}
	return c, nil
}

// --- keys ---

func (f *fakeStore) ActiveSigningKey(_ context.Context) (store.SigningKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	for _, k := range f.keys {
		if k.Status == "active" && !k.NotBefore.After(now) && k.ExpiresAt.After(now) {
			return k, nil
		}
	}
	return store.SigningKey{}, store.ErrNoActiveKey
}

func (f *fakeStore) SigningKeys(_ context.Context) ([]store.SigningKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	out := []store.SigningKey{}
	for _, k := range f.keys {
		if !k.NotBefore.After(now) && k.ExpiresAt.After(now) {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeStore) EnsureActiveSigningKey(_ context.Context, candidate store.NewSigningKey) (store.SigningKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	for _, k := range f.keys {
		if k.Status == "active" && !k.NotBefore.After(now) && k.ExpiresAt.After(now) {
			return k, nil
		}
	}
	f.keyCreates++
	f.nextID++
	key := store.SigningKey{
		ID: f.nextID, KID: candidate.KID, Alg: candidate.Alg, Status: "active",
		NotBefore: candidate.NotBefore, ExpiresAt: candidate.ExpiresAt,
		PublicKey: candidate.PublicKey, PrivateKeyEnc: candidate.PrivateKeyEnc,
	}
	f.keys = append(f.keys, key)
	return key, nil
}

func (f *fakeStore) RetireSigningKey(_ context.Context, kid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, k := range f.keys {
		if k.KID == kid {
			f.keys[i].Status = "retired"
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) keyCreateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keyCreates
}

// --- sessions ---

func (f *fakeStore) CreateSession(_ context.Context, s store.NewSession) (store.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	sess := store.Session{
		ID: f.nextID, Sub: s.Sub, AuthTime: s.AuthTime,
		LastSeenAt: time.Now(), ExpiresAt: s.ExpiresAt,
	}
	f.sessions[hex.EncodeToString(s.TokenHash)] = sess
	return sess, nil
}

func (f *fakeStore) SessionByTokenHash(_ context.Context, hash []byte) (store.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[hex.EncodeToString(hash)]
	if !ok || time.Now().After(s.ExpiresAt) {
		return store.Session{}, store.ErrNotFound
	}
	return s, nil
}

func (f *fakeStore) RotateSession(_ context.Context, oldHash, newHash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[hex.EncodeToString(oldHash)]
	if !ok {
		return store.ErrNotFound
	}
	delete(f.sessions, hex.EncodeToString(oldHash))
	f.sessions[hex.EncodeToString(newHash)] = s
	return nil
}

func (f *fakeStore) RevokeUserSessions(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return nil
	}
	for h, s := range f.sessions {
		if s.Sub == u.Sub {
			delete(f.sessions, h)
		}
	}
	return nil
}

func (f *fakeStore) sessionCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

// --- ephemeral (codes/states/backup) ---

func (f *fakeStore) SaveAuthCode(_ context.Context, c store.NewAuthCode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[hex.EncodeToString(c.CodeHash)] = store.AuthCode{
		CodeHash: c.CodeHash, ClientID: c.ClientID, Sub: c.Sub, RedirectURI: c.RedirectURI,
		CodeChallenge: c.CodeChallenge, CodeChallengeMethod: c.CodeChallengeMethod, Nonce: c.Nonce,
		Scope: c.Scope, AuthTime: c.AuthTime, ExpiresAt: c.ExpiresAt, FamilyID: c.FamilyID,
	}
	return nil
}

func (f *fakeStore) ConsumeAuthCode(_ context.Context, codeHash []byte) (store.AuthCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := hex.EncodeToString(codeHash)
	row, ok := f.codes[h]
	if !ok || !row.ExpiresAt.After(time.Now()) {
		return store.AuthCode{}, store.ErrNotFound
	}
	delete(f.codes, h)
	return row, nil
}

func (f *fakeStore) SaveEphemeralState(_ context.Context, s store.NewEphemeralState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[hex.EncodeToString(s.StateHash)] = store.EphemeralState{
		ClientID: s.ClientID, RedirectURI: s.RedirectURI, CodeChallenge: s.CodeChallenge,
		Nonce: s.Nonce, Scope: s.Scope, ExpiresAt: s.ExpiresAt,
	}
	return nil
}

func (f *fakeStore) ConsumeEphemeralState(_ context.Context, stateHash []byte) (store.EphemeralState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := hex.EncodeToString(stateHash)
	v, ok := f.states[h]
	if !ok {
		return store.EphemeralState{}, store.ErrNotFound
	}
	delete(f.states, h)
	return v, nil
}

func (f *fakeStore) ConsumeBackupCode(_ context.Context, userID int64, codeHash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	set := f.backup[userID]
	if set == nil || !set[hex.EncodeToString(codeHash)] {
		return store.ErrNotFound
	}
	delete(set, hex.EncodeToString(codeHash))
	return nil
}

// --- email tokens ---

func (f *fakeStore) Issue(_ context.Context, userID int64, kind store.EmailTokenKind) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := fakeRandToken("email-")
	f.emailToks[hex.EncodeToString(store.HashToken(tok))] = userID
	return tok, nil
}

func (f *fakeStore) Consume(_ context.Context, kind store.EmailTokenKind, token string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := hex.EncodeToString(store.HashToken(token))
	id, ok := f.emailToks[h]
	if !ok {
		return 0, store.ErrNotFound
	}
	delete(f.emailToks, h)
	return id, nil
}

func (f *fakeStore) CleanupExpiredEmailTokens(_ context.Context) error { return nil }

// --- refresh ---

func (f *fakeStore) CreateRefreshFamily(_ context.Context, userID int64, ttl time.Duration) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshSeq++
	family := fmt.Sprintf("fam-%d", f.refreshSeq)
	tok := fakeRandToken("rt-")
	f.refresh[hex.EncodeToString(store.HashToken(tok))] = &fakeRefresh{
		family: family, userID: userID, expiresAt: time.Now().Add(ttl),
	}
	return family, tok, nil
}

func (f *fakeStore) RotateRefreshToken(_ context.Context, oldToken string, ttl, grace time.Duration) (string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt, ok := f.refresh[hex.EncodeToString(store.HashToken(oldToken))]
	if !ok {
		return "", 0, store.ErrNotFound
	}
	now := time.Now()
	if now.After(rt.expiresAt) {
		return "", 0, store.ErrTokenExpired
	}
	if rt.revoked {
		f.revokeFamilyLocked(rt.family)
		return "", 0, store.ErrTokenReuse
	}
	if rt.replaced && now.After(rt.graceUntil) {
		f.revokeFamilyLocked(rt.family)
		return "", 0, store.ErrTokenReuse
	}
	f.refreshSeq++
	newTok := fakeRandToken("rt-")
	f.refresh[hex.EncodeToString(store.HashToken(newTok))] = &fakeRefresh{
		family: rt.family, userID: rt.userID, expiresAt: now.Add(ttl),
	}
	rt.replaced = true
	rt.graceUntil = now.Add(grace)
	return newTok, rt.userID, nil
}

func (f *fakeStore) revokeFamilyLocked(family string) {
	for _, rt := range f.refresh {
		if rt.family == family {
			rt.revoked = true
		}
	}
}

func (f *fakeStore) RevokeRefreshToken(_ context.Context, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rt, ok := f.refresh[hex.EncodeToString(store.HashToken(token))]; ok {
		rt.revoked = true
	}
	return nil
}

func (f *fakeStore) RevokeUserRefreshTokens(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rt := range f.refresh {
		if rt.userID == userID {
			rt.revoked = true
		}
	}
	return nil
}

func (f *fakeStore) RevokeRefreshFamily(_ context.Context, familyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeFamilyLocked(familyID)
	return nil
}

func (f *fakeStore) CleanupExpired(_ context.Context) error { return nil }

func (f *fakeStore) tokenRevoked(token string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt, ok := f.refresh[hex.EncodeToString(store.HashToken(token))]
	return ok && rt.revoked
}

func (f *fakeStore) familyOf(token string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rt, ok := f.refresh[hex.EncodeToString(store.HashToken(token))]; ok {
		return rt.family
	}
	return ""
}

func (f *fakeStore) familyAllRevoked(family string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := false
	for _, rt := range f.refresh {
		if rt.family == family {
			seen = true
			if !rt.revoked {
				return false
			}
		}
	}
	return seen
}

func (f *fakeStore) refreshTokenCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.refresh)
}

// --- totp store ---

func (f *fakeStore) RegisterTOTPFailure(_ context.Context, userID int64, maxAttempts int, lockout time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if until, ok := f.totpLock[userID]; ok && until.After(time.Now()) {
		return true, nil
	}
	f.totpFail[userID]++
	if f.totpFail[userID] >= maxAttempts {
		f.totpLock[userID] = time.Now().Add(lockout)
		return true, nil
	}
	return false, nil
}

func (f *fakeStore) ClearTOTPFailures(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.totpFail, userID)
	delete(f.totpLock, userID)
	return nil
}

func (f *fakeStore) UpdateTOTPLastTimestep(_ context.Context, userID int64, timestep int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok || timestep <= u.TotpLastTimestep {
		return store.ErrTOTPReplay
	}
	u.TotpLastTimestep = timestep
	f.users[userID] = u
	return nil
}

func (f *fakeStore) SetTOTPSecret(_ context.Context, userID int64, secretEnc []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.TotpSecretEnc = secretEnc
	f.users[userID] = u
	return nil
}

func (f *fakeStore) EnableTOTP(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.TotpEnabled = true
	f.users[userID] = u
	return nil
}

func (f *fakeStore) DisableTOTP(_ context.Context, userID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok || u.DeletedAt != nil {
		return store.ErrNotFound
	}
	u.TotpEnabled = false
	u.TotpSecretEnc = nil
	u.TotpLastTimestep = 0
	u.TotpFailedAttempts = 0
	u.TotpLockedUntil = nil
	f.users[userID] = u
	delete(f.backup, userID)
	delete(f.totpFail, userID)
	delete(f.totpLock, userID)
	return nil
}

func (f *fakeStore) SetUserVerifiedEmail(_ context.Context, userID int64, emailNormalized string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok || u.DeletedAt != nil || (u.EmailNormalized != nil && *u.EmailNormalized != "") {
		return store.ErrNotFound
	}
	for _, other := range f.users {
		if other.ID != userID && other.DeletedAt == nil && other.EmailNormalized != nil && *other.EmailNormalized == emailNormalized {
			return store.ErrEmailExists
		}
	}
	e := emailNormalized
	u.EmailNormalized = &e
	u.EmailVerified = true
	f.users[userID] = u
	return nil
}

func (f *fakeStore) SetBackupCodeHashes(_ context.Context, userID int64, hashes [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	set := map[string]bool{}
	for _, h := range hashes {
		set[hex.EncodeToString(h)] = true
	}
	f.backup[userID] = set
	return nil
}

// --- OIDCRuntimeStore (этап 6: персистентность рестарта) -----------------------

func rtKey(kind store.OIDCRuntimeKind, key string) string {
	return string(kind) + "|" + key
}

func (f *fakeStore) SaveRuntimeState(_ context.Context, s store.NewRuntimeState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	row := store.RuntimeState{Kind: s.Kind, Key: s.Key, Payload: s.Payload, ExpiresAt: s.ExpiresAt}
	if s.Subject != "" {
		row.Subject = &s.Subject
	}
	if s.FamilyID != "" {
		row.FamilyID = &s.FamilyID
	}
	f.runtime[rtKey(s.Kind, s.Key)] = row
	return nil
}

func (f *fakeStore) RuntimeState(_ context.Context, kind store.OIDCRuntimeKind, key string) (store.RuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	row, ok := f.runtime[rtKey(kind, key)]
	if !ok || time.Now().After(row.ExpiresAt) {
		return store.RuntimeState{}, store.ErrNotFound
	}
	return row, nil
}

func (f *fakeStore) DeleteRuntimeState(_ context.Context, kind store.OIDCRuntimeKind, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.runtime, rtKey(kind, key))
	return nil
}

func (f *fakeStore) DeleteRuntimeStateBySubject(_ context.Context, kind store.OIDCRuntimeKind, subject string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, row := range f.runtime {
		if row.Kind == kind && row.Subject != nil && *row.Subject == subject {
			delete(f.runtime, k)
		}
	}
	return nil
}

func (f *fakeStore) DeleteRuntimeStateByFamily(_ context.Context, familyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, row := range f.runtime {
		if row.FamilyID != nil && *row.FamilyID == familyID {
			delete(f.runtime, k)
		}
	}
	return nil
}
