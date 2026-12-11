// Адаптер op.Storage поверх store-интерфейсов.
//
// Хранение по местам (схема auth не имеет таблиц под pending auth-request,
// мета refresh/access и tombstones кодов):
//   - pending auth-requests, refresh/access-мета и tombstones — память
//     процесса (как pending TOTP-challenge в broker этапа 4). Рестарт
//     теряет pending-авторизации и мета refresh (refresh-токены БД при
//     этом остаются валидны для broker.Refresh, но не для /token:
//     TokenRequestByRefreshToken мета не найдёт). Многорепличная работа
//     потребует таблиц auth_requests/refresh-мета — этап 6/ops.
//   - сами auth codes — в БД (auth.oauth_codes, только хэш, TTL<=60s):
//     пишутся в SaveAuthCode, атомарно погашаются в AuthRequestByCode
//     через EphemeralStore.ConsumeAuthCode. Reuse после погашения
//     детектится tombstone в памяти (+ fallback-погашение строки БД,
//     если pending потерян после рестарта, но строка ещё жива) и
//     отзывает семью через RefreshStore.RevokeRefreshFamily.
//   - refresh-токены — только хэш в БД; ротация store.RotateRefreshToken
//     (family+grace в postgres), сырой токен брокер выдаёт при логине
//     (FinalizeLogin) и при ротации — адаптер возвращает его клиенту
//     из CreateAccessAndRefreshTokens, как задумано формой этапа 4.
//   - access-токены существуют только как JWT (RS256); jti→scopes/
//     client мета в памяти нужна лишь userinfo/introspection/revoke.
package oidc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"goauth/broker"
	"goauth/internal/crypto"
	"goauth/store"
)

var (
	_ op.Storage                        = (*Storage)(nil)
	_ op.CanSetUserinfoFromRequest      = (*Storage)(nil)
	_ op.CanGetPrivateClaimsFromRequest = (*Storage)(nil)
)

// Storage — реализация zitadel op.Storage поверх store/*.
type Storage struct {
	cfg normalizedConfig

	mu          sync.Mutex
	pending     map[string]*authRequestState
	codes       map[string]string // hex(codeHash) -> requestID
	usedCodes   map[string]usedCode
	refreshMeta map[string]*refreshMeta // hex(tokenHash) -> meta
	accessMeta  map[string]*accessMeta  // jti -> meta
}

type usedCode struct {
	familyID  string
	subject   string
	expiresAt time.Time
}

type refreshMeta struct {
	rawToken  string // сырой токен нужен только для точного отзыва по /revoke
	subject   string
	clientID  string
	familyID  string
	scopes    []string
	audience  []string
	amr       []string
	authTime  time.Time
	expiresAt time.Time
}

type accessMeta struct {
	subject   string
	clientID  string
	scopes    []string
	audience  []string
	expiresAt time.Time
}

// --- authRequestState ---------------------------------------------------------

type authRequestState struct {
	mu        sync.Mutex
	id        string
	req       oidc.AuthRequest // снимок распарсенного запроса (неизменяем)
	subject   string           // hint-subject, после логина — аутентифицированный sub
	done      bool
	authTime  time.Time
	createdAt time.Time
	amr       []string
	audience  []string

	login        *broker.LoginResult // результат FinalizeLogin (сырой refresh одноразовый)
	passwordUser *broker.AuthenticatedUser
	codeHash     []byte
	codeConsumed bool
}

func cloneAuthRequest(r *oidc.AuthRequest) oidc.AuthRequest {
	cp := *r
	cp.Scopes = append(oidc.SpaceDelimitedArray(nil), r.Scopes...)
	cp.Prompt = append(oidc.SpaceDelimitedArray(nil), r.Prompt...)
	cp.ACRValues = append(oidc.SpaceDelimitedArray(nil), r.ACRValues...)
	cp.UILocales = append(oidc.Locales(nil), r.UILocales...)
	if r.MaxAge != nil {
		v := *r.MaxAge
		cp.MaxAge = &v
	}
	return cp
}

func (s *authRequestState) GetID() string { return s.id }

func (s *authRequestState) GetACR() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ""
}

func (s *authRequestState) GetAMR() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.amr...)
}

func (s *authRequestState) GetAudience() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.audience...)
}

func (s *authRequestState) GetAuthTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authTime
}

func (s *authRequestState) GetClientID() string { return s.req.ClientID }

func (s *authRequestState) GetCodeChallenge() *oidc.CodeChallenge {
	if s.req.CodeChallenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: s.req.CodeChallenge, Method: s.req.CodeChallengeMethod}
}

func (s *authRequestState) GetNonce() string { return s.req.Nonce }

func (s *authRequestState) GetRedirectURI() string { return s.req.RedirectURI }

func (s *authRequestState) GetResponseType() oidc.ResponseType { return s.req.ResponseType }

func (s *authRequestState) GetResponseMode() oidc.ResponseMode { return s.req.ResponseMode }

func (s *authRequestState) GetScopes() []string {
	return append([]string(nil), s.req.Scopes...)
}

func (s *authRequestState) GetState() string { return s.req.State }

func (s *authRequestState) GetSubject() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subject
}

func (s *authRequestState) Done() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done
}

var (
	_ op.AuthRequest    = (*authRequestState)(nil)
	_ op.TokenRequest   = (*authRequestState)(nil)
	_ op.IDTokenRequest = (*authRequestState)(nil)
)

// --- refreshTokenRequest -------------------------------------------------------

type refreshTokenRequest struct {
	subject  string
	clientID string
	scopes   []string
	audience []string
	amr      []string
	authTime time.Time
	familyID string
}

func (r *refreshTokenRequest) GetAMR() []string {
	return append([]string(nil), r.amr...)
}
func (r *refreshTokenRequest) GetAudience() []string {
	return append([]string(nil), r.audience...)
}
func (r *refreshTokenRequest) GetAuthTime() time.Time { return r.authTime }
func (r *refreshTokenRequest) GetClientID() string    { return r.clientID }
func (r *refreshTokenRequest) GetScopes() []string {
	return append([]string(nil), r.scopes...)
}
func (r *refreshTokenRequest) GetSubject() string { return r.subject }
func (r *refreshTokenRequest) SetCurrentScopes(scopes []string) {
	r.scopes = append([]string(nil), scopes...)
}

var (
	_ op.RefreshTokenRequest = (*refreshTokenRequest)(nil)
	_ op.TokenRequest        = (*refreshTokenRequest)(nil)
	_ op.IDTokenRequest      = (*refreshTokenRequest)(nil)
)

// --- helpers -------------------------------------------------------------------

func tokenHashHex(token string) string {
	return hex.EncodeToString(store.HashToken(token))
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("oidc: entropy: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// purgeExpiredLocked лениво чистит истёкшие записи (без тикеров:
// вызывается из горячих путей с низкой частотой). s.mu должен быть взят.
func (s *Storage) purgeExpiredLocked(now time.Time) {
	for id, st := range s.pending {
		if now.After(st.createdAt.Add(s.cfg.authReqTTL)) {
			delete(s.pending, id)
		}
	}
	for h, id := range s.codes {
		if _, ok := s.pending[id]; !ok {
			delete(s.codes, h)
		}
	}
	for h, u := range s.usedCodes {
		if now.After(u.expiresAt) {
			delete(s.usedCodes, h)
		}
	}
	for h, m := range s.refreshMeta {
		if now.After(m.expiresAt) {
			delete(s.refreshMeta, h)
		}
	}
	for id, m := range s.accessMeta {
		if now.After(m.expiresAt) {
			delete(s.accessMeta, id)
		}
	}
}

func (s *Storage) purgeRefreshMetaFamilyLocked(familyID string) {
	for h, m := range s.refreshMeta {
		if m.familyID == familyID {
			delete(s.refreshMeta, h)
		}
	}
}

func (s *Storage) lookupPendingLocked(id string) (*authRequestState, error) {
	st, ok := s.pending[id]
	if !ok {
		return nil, ErrRequestNotFound
	}
	if s.cfg.now().After(st.createdAt.Add(s.cfg.authReqTTL)) {
		delete(s.pending, id)
		return nil, ErrRequestNotFound
	}
	return st, nil
}

// revokeFamily отзывает refresh-семью в БД и чистит её мету.
func (s *Storage) revokeFamily(ctx context.Context, familyID string) error {
	if familyID == "" {
		return nil
	}
	if err := s.cfg.cfg.Refresh.RevokeRefreshFamily(ctx, familyID); err != nil {
		return fmt.Errorf("oidc: revoke refresh family: %w", err)
	}
	s.mu.Lock()
	s.purgeRefreshMetaFamilyLocked(familyID)
	s.mu.Unlock()
	return nil
}

func subjectAndClient(req op.TokenRequest) (string, string) {
	clientID := ""
	switch r := req.(type) {
	case *authRequestState:
		clientID = r.GetClientID()
	case *refreshTokenRequest:
		clientID = r.GetClientID()
	case op.IDTokenRequest:
		clientID = r.GetClientID()
	}
	return req.GetSubject(), clientID
}

// newAccessToken регистрирует access-мета и возвращает jti+exp.
func (s *Storage) newAccessToken(req op.TokenRequest) (string, time.Time, error) {
	jti, err := randomID()
	if err != nil {
		return "", time.Time{}, err
	}
	subject, clientID := subjectAndClient(req)
	exp := s.cfg.now().Add(s.cfg.accessTTL)
	s.mu.Lock()
	s.accessMeta[jti] = &accessMeta{
		subject:   subject,
		clientID:  clientID,
		scopes:    req.GetScopes(),
		audience:  req.GetAudience(),
		expiresAt: exp,
	}
	s.mu.Unlock()
	return jti, exp, nil
}

// --- op.Storage: AuthStorage ---------------------------------------------------

// CreateAuthRequest сохраняет pending-авторизацию в памяти. PKCE S256
// обязателен (поверх клиентской проверки challenge на /token) и openid
// scope обязателен для OIDC code flow.
func (s *Storage) CreateAuthRequest(ctx context.Context, authReq *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	if authReq.CodeChallenge == "" || authReq.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("PKCE S256 is required")
	}
	if authReq.ResponseType != oidc.ResponseTypeCode {
		return nil, oidc.ErrInvalidRequest().WithDescription("only response_type=code is supported")
	}
	if !slices.Contains([]string(authReq.Scopes), oidc.ScopeOpenID) {
		return nil, oidc.ErrInvalidScope().WithDescription("openid scope is required")
	}
	if len(authReq.Prompt) == 1 && authReq.Prompt[0] == oidc.PromptNone && userID == "" {
		return nil, oidc.ErrLoginRequired()
	}
	id, err := crypto.RandomToken(32)
	if err != nil {
		return nil, fmt.Errorf("oidc: auth request id: %w", err)
	}
	now := s.cfg.now()
	st := &authRequestState{
		id:        id,
		req:       cloneAuthRequest(authReq),
		subject:   userID,
		createdAt: now,
		audience:  []string{s.cfg.audience},
	}
	s.mu.Lock()
	s.purgeExpiredLocked(now)
	s.pending[id] = st
	s.mu.Unlock()
	return st, nil
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.lookupPendingLocked(id)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// SaveAuthCode пишет строку auth.oauth_codes (только хэш кода). Семья —
// из LoginResult логина (FinalizeLogin при завершении авторизации).
func (s *Storage) SaveAuthCode(ctx context.Context, id string, code string) error {
	s.mu.Lock()
	st, err := s.lookupPendingLocked(id)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	st.mu.Lock()
	if !st.done || st.login == nil || st.login.RefreshFamilyID == "" {
		st.mu.Unlock()
		return fmt.Errorf("%w: login not completed", ErrRequestNotFound)
	}
	familyID := st.login.RefreshFamilyID
	authTime := st.authTime
	subject := st.subject
	st.mu.Unlock()

	now := s.cfg.now()
	expiresAt := now.Add(s.cfg.codeTTL)
	if maxExp := authTime.Add(maxCodeTTL); expiresAt.After(maxExp) {
		expiresAt = maxExp
	}
	if !expiresAt.After(now) {
		return fmt.Errorf("%w: auth code window expired", ErrRequestNotFound)
	}
	codeHash := store.HashToken(code)
	if err := s.cfg.cfg.Ephemeral.SaveAuthCode(ctx, store.NewAuthCode{
		CodeHash:            codeHash,
		ClientID:            st.req.ClientID,
		Sub:                 subject,
		RedirectURI:         st.req.RedirectURI,
		CodeChallenge:       strPtrOrNil(st.req.CodeChallenge),
		CodeChallengeMethod: strPtrOrNil(string(st.req.CodeChallengeMethod)),
		Nonce:               strPtrOrNil(st.req.Nonce),
		Scope:               strings.Join(st.req.Scopes, " "),
		AuthTime:            authTime,
		ExpiresAt:           expiresAt,
		FamilyID:            familyID,
	}); err != nil {
		return fmt.Errorf("oidc: save auth code: %w", err)
	}

	st.mu.Lock()
	st.codeHash = codeHash
	st.mu.Unlock()
	s.mu.Lock()
	s.codes[hex.EncodeToString(codeHash)] = id
	s.mu.Unlock()
	return nil
}

// AuthRequestByCode атомарно погашает код в БД (ConsumeAuthCode) и ставит
// tombstone. Повторное предъявление погашенного кода = reuse: семья,
// выданная по коду, отзывается (RevokeRefreshFamily), запрос отклоняется.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	codeHash := store.HashToken(code)
	h := hex.EncodeToString(codeHash)

	s.mu.Lock()
	if used, ok := s.usedCodes[h]; ok {
		s.mu.Unlock()
		if err := s.revokeFamily(ctx, used.familyID); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("oidc: auth code reuse detected")
	}
	requestID, inPending := s.codes[h]
	s.mu.Unlock()

	row, err := s.cfg.cfg.Ephemeral.ConsumeAuthCode(ctx, codeHash)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("oidc: consume auth code: %w", err)
		}
		// Строки в БД нет. Если pending ещё жив и код не погашен — это
		// истёкший код; если tombstone уже стоит, мы обрабатывали выше.
		return nil, fmt.Errorf("oidc: auth code invalid or expired")
	}
	// Код погашен в БД: tombstone с семьёй из строки (или pending).
	familyID := row.FamilyID
	subject := row.Sub
	s.mu.Lock()
	s.usedCodes[h] = usedCode{familyID: familyID, subject: subject, expiresAt: s.cfg.now().Add(s.cfg.refreshTTL)}
	s.mu.Unlock()

	if !inPending {
		// Pending потерян (рестарт), но строка БД только что погашена
		// этим первым предъявлением: обменять код не на что (нет
		// auth-request/семьи логина), отклоняем без отзыва семьи —
		// код никогда не был обменян. Reuse уже обменянного кода
		// после рестарта ловится только tombstone в памяти (строка
		// БД к тому моменту удалена) — отклонение без отзыва семьи.
		return nil, fmt.Errorf("oidc: auth code invalid or expired")
	}
	s.mu.Lock()
	st, err := s.lookupPendingLocked(requestID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	st.mu.Lock()
	st.codeConsumed = true
	st.mu.Unlock()
	return st, nil
}

func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.pending[id]
	if !ok {
		return nil
	}
	delete(s.pending, id)
	if st.codeHash != nil {
		delete(s.codes, hex.EncodeToString(st.codeHash))
	}
	return nil
}

// CreateAccessToken — stateless JWT (jti+exp в мета); для code flow без
// offline_access refresh-семья логина не выдаётся клиенту и отзывается.
func (s *Storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	if st, ok := request.(*authRequestState); ok {
		st.mu.Lock()
		var rawRefresh string
		if st.login != nil {
			rawRefresh = st.login.RefreshToken
			st.login.RefreshToken = ""
		}
		st.mu.Unlock()
		if rawRefresh != "" {
			if err := s.cfg.cfg.Refresh.RevokeRefreshToken(ctx, rawRefresh); err != nil {
				return "", time.Time{}, fmt.Errorf("oidc: revoke unused refresh token: %w", err)
			}
		}
	}
	return s.newAccessToken(request)
}

// CreateAccessAndRefreshTokens: code flow возвращает refresh-токен брокера
// из логина; refresh flow ротирует через store (семья+grace) и сохраняет
// клиент/scope/audience/amr/auth_time из исходной авторизации.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	now := s.cfg.now()
	s.mu.Lock()
	s.purgeExpiredLocked(now)
	s.mu.Unlock()

	if currentRefreshToken != "" {
		return s.rotateRefresh(ctx, request, currentRefreshToken)
	}

	st, ok := request.(*authRequestState)
	if !ok {
		return "", "", time.Time{}, fmt.Errorf("oidc: unsupported token request for code flow: %T", request)
	}
	st.mu.Lock()
	if st.login == nil || st.login.RefreshToken == "" {
		st.mu.Unlock()
		return "", "", time.Time{}, fmt.Errorf("oidc: no refresh token issued for auth request (already used or not logged in)")
	}
	raw := st.login.RefreshToken
	familyID := st.login.RefreshFamilyID
	refreshExp := st.login.RefreshExpiry
	subject := st.subject
	amr := append([]string(nil), st.amr...)
	authTime := st.authTime
	audience := append([]string(nil), st.audience...)
	st.login.RefreshToken = "" // одноразово
	st.mu.Unlock()
	if refreshExp.IsZero() {
		refreshExp = now.Add(s.cfg.refreshTTL)
	}

	s.mu.Lock()
	s.refreshMeta[tokenHashHex(raw)] = &refreshMeta{
		rawToken: raw, subject: subject, clientID: st.req.ClientID, familyID: familyID,
		scopes: st.GetScopes(), audience: audience, amr: amr, authTime: authTime, expiresAt: refreshExp,
	}
	s.mu.Unlock()

	jti, exp, err := s.newAccessToken(request)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return jti, raw, exp, nil
}

func (s *Storage) rotateRefresh(ctx context.Context, request op.TokenRequest, current string) (string, string, time.Time, error) {
	h := tokenHashHex(current)
	s.mu.Lock()
	meta := s.refreshMeta[h]
	s.mu.Unlock()
	if meta == nil {
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token not found")
	}
	if s.cfg.now().After(meta.expiresAt) {
		s.mu.Lock()
		delete(s.refreshMeta, h)
		s.mu.Unlock()
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token expired")
	}

	newToken, userID, err := s.cfg.cfg.Refresh.RotateRefreshToken(ctx, current, s.cfg.refreshTTL, s.cfg.refreshGrace)
	if err != nil {
		if errors.Is(err, store.ErrTokenReuse) {
			// store уже отозвал семью в БД; чистим мету семьи.
			s.mu.Lock()
			s.purgeRefreshMetaFamilyLocked(meta.familyID)
			s.mu.Unlock()
			return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token reuse detected")
		}
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token invalid")
	}

	// sub по user_id authoritative (этап 5, UserByID).
	user, err := s.cfg.cfg.Users.UserByID(ctx, userID)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("oidc: refresh user lookup: %w", err)
	}
	if user.Sub != meta.subject {
		return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription("refresh token subject mismatch")
	}

	s.mu.Lock()
	s.refreshMeta[tokenHashHex(newToken)] = &refreshMeta{
		rawToken: newToken, subject: user.Sub, clientID: meta.clientID, familyID: meta.familyID,
		scopes: request.GetScopes(), audience: request.GetAudience(), amr: meta.amr,
		authTime: meta.authTime, expiresAt: s.cfg.now().Add(s.cfg.refreshTTL),
	}
	s.mu.Unlock()

	jti, exp, err := s.newAccessToken(request)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return jti, newToken, exp, nil
}

func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	h := tokenHashHex(refreshToken)
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, ok := s.refreshMeta[h]
	if !ok || s.cfg.now().After(meta.expiresAt) {
		if ok {
			delete(s.refreshMeta, h)
		}
		return nil, op.ErrInvalidRefreshToken
	}
	return &refreshTokenRequest{
		subject: meta.subject, clientID: meta.clientID, scopes: meta.scopes,
		audience: meta.audience, amr: meta.amr, authTime: meta.authTime, familyID: meta.familyID,
	}, nil
}

// TerminateSession (end_session): отзыв всех сессий и refresh-семей
// пользователя. Привязки семья↔клиент в схеме нет — отзыв шире одного
// клиента (безопасная сторона; зафиксировано в отчёте этапа 5).
func (s *Storage) TerminateSession(ctx context.Context, userID string, clientID string) error {
	user, err := s.cfg.cfg.Users.UserBySub(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // идемпотентный logout неизвестного sub
		}
		return fmt.Errorf("oidc: terminate session user lookup: %w", err)
	}
	if s.cfg.cfg.Sessions != nil {
		if err := s.cfg.cfg.Sessions.RevokeUserSessions(ctx, user.ID); err != nil {
			return fmt.Errorf("oidc: terminate session revoke sessions: %w", err)
		}
	}
	if err := s.cfg.cfg.Refresh.RevokeUserRefreshTokens(ctx, user.ID); err != nil {
		return fmt.Errorf("oidc: terminate session revoke refresh: %w", err)
	}
	s.mu.Lock()
	for h, m := range s.refreshMeta {
		if m.subject == userID {
			delete(s.refreshMeta, h)
		}
	}
	for id, m := range s.accessMeta {
		if m.subject == userID {
			delete(s.accessMeta, id)
		}
	}
	s.mu.Unlock()
	return nil
}

// GetRefreshTokenInfo: userID=sub, tokenID="refresh:<hex(hash)>".
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (string, string, error) {
	h := tokenHashHex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, ok := s.refreshMeta[h]
	if !ok || s.cfg.now().After(meta.expiresAt) {
		return "", "", op.ErrInvalidRefreshToken
	}
	if clientID != "" && meta.clientID != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return meta.subject, "refresh:" + h, nil
}

// RevokeToken: refresh — отзыв токена в store и чистка меты; access —
// только чистка меты (JWT stateless, живёт до exp<=15 мин).
func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID string, userID string, clientID string) *oidc.Error {
	// Прямой refresh-токен или наш tokenID "refresh:<hex>".
	if strings.HasPrefix(tokenOrTokenID, "refresh:") {
		h := strings.TrimPrefix(tokenOrTokenID, "refresh:")
		s.mu.Lock()
		meta := s.refreshMeta[h]
		s.mu.Unlock()
		if meta != nil {
			if clientID != "" && meta.clientID != clientID {
				return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
			}
			if err := s.cfg.cfg.Refresh.RevokeRefreshToken(ctx, meta.rawToken); err != nil {
				return oidc.ErrServerError().WithParent(err)
			}
			s.mu.Lock()
			delete(s.refreshMeta, h)
			s.mu.Unlock()
		}
		return nil
	}
	s.mu.Lock()
	if meta, ok := s.refreshMeta[tokenHashHex(tokenOrTokenID)]; ok {
		raw := meta.rawToken
		h := tokenHashHex(tokenOrTokenID)
		s.mu.Unlock()
		if err := s.cfg.cfg.Refresh.RevokeRefreshToken(ctx, raw); err != nil {
			return oidc.ErrServerError().WithParent(err)
		}
		s.mu.Lock()
		delete(s.refreshMeta, h)
		s.mu.Unlock()
		return nil
	}
	// Access-token jti (или неизвестный токен — RFC 7009: успех).
	delete(s.accessMeta, tokenOrTokenID)
	s.mu.Unlock()
	return nil
}

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	key, err := s.ensureActiveSigningKey(ctx)
	if err != nil {
		return nil, err
	}
	priv, err := s.parseSigningKey(key)
	if err != nil {
		return nil, err
	}
	return &signingKeyAdapter{kid: key.KID, alg: jose.SignatureAlgorithm(key.Alg), key: priv}, nil
}

func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	keys, err := s.cfg.cfg.Keys.SigningKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("oidc: signing keys: %w", err)
	}
	out := make([]op.Key, 0, len(keys))
	for _, k := range keys {
		pub, err := parsePublicKey(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("oidc: signing key %q: %w", k.KID, err)
		}
		out = append(out, &publicKeyAdapter{kid: k.KID, alg: jose.SignatureAlgorithm(k.Alg), key: pub})
	}
	return out, nil
}

// --- op.Storage: OPStorage -----------------------------------------------------

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	c, err := s.cfg.cfg.Clients.ClientByID(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("oidc: client %q: %w", clientID, err)
	}
	return newOPClient(c, s.cfg.loginURL, s.cfg.idTokenTTL, s.cfg.extraScopes), nil
}

// AuthorizeClientIDSecret: схема не хранит секретов клиентов (все клиенты
// публичные, auth_method=none) — секрет игнорируется, проверяется только
// существование клиента. Confidential-клиентов в схеме нет.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID string, clientSecret string) error {
	if _, err := s.cfg.cfg.Clients.ClientByID(ctx, clientID); err != nil {
		return fmt.Errorf("oidc: authorize client %q: %w", clientID, err)
	}
	return nil
}

// SetUserinfoFromScopes — deprecated в zitadel, намеренно пустая
// реализация (реальную работу делает SetUserinfoFromRequest).
func (s *Storage) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	return nil
}

func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, token op.IDTokenRequest, scopes []string) error {
	return s.fillUserInfo(ctx, userinfo, token.GetSubject(), scopes)
}

// SetUserinfoFromToken (userinfo endpoint): scopes из access-меты по jti;
// при промахе (рестарт) — только sub (безопасный минимум, без email).
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	s.mu.Lock()
	meta := s.accessMeta[tokenID]
	s.mu.Unlock()
	scopes := []string{oidc.ScopeOpenID}
	if meta != nil {
		if meta.subject != subject {
			return fmt.Errorf("oidc: userinfo token subject mismatch")
		}
		scopes = meta.scopes
	}
	return s.fillUserInfo(ctx, userinfo, subject, scopes)
}

func (s *Storage) SetIntrospectionFromToken(ctx context.Context, introspection *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	s.mu.Lock()
	meta := s.accessMeta[tokenID]
	s.mu.Unlock()
	if meta == nil {
		return fmt.Errorf("oidc: token not known")
	}
	if meta.clientID != clientID {
		return fmt.Errorf("oidc: token was not issued for this client")
	}
	if meta.subject != subject {
		return fmt.Errorf("oidc: token subject mismatch")
	}
	introspection.Expiration = oidc.FromTime(meta.expiresAt)
	introspection.Scope = meta.scopes
	introspection.ClientID = meta.clientID
	ui := new(oidc.UserInfo)
	if err := s.fillUserInfo(ctx, ui, subject, meta.scopes); err != nil {
		return err
	}
	introspection.SetUserInfo(ui)
	return nil
}

// fillUserInfo: sub всегда; email/email_verified — только при scope email.
// Профиль-колонок в users нет (profile scope даёт только sub).
func (s *Storage) fillUserInfo(ctx context.Context, ui *oidc.UserInfo, subject string, scopes []string) error {
	user, err := s.cfg.cfg.Users.UserBySub(ctx, subject)
	if err != nil {
		return fmt.Errorf("oidc: userinfo user lookup: %w", err)
	}
	ui.Subject = user.Sub
	if slices.Contains(scopes, oidc.ScopeEmail) && user.EmailNormalized != nil && *user.EmailNormalized != "" {
		ui.Email = *user.EmailNormalized
		ui.EmailVerified = oidc.Bool(user.EmailVerified)
	}
	return nil
}

func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	return nil, nil
}

func (s *Storage) GetPrivateClaimsFromRequest(ctx context.Context, request op.TokenRequest, restrictedScopes []string) (map[string]any, error) {
	return nil, nil
}

// GetKeyByIDAndClientID — private_key_jwt не поддержан (AuthMethodPost/
// PrivateKeyJWT отключены в конфиге провайдера).
func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return nil, fmt.Errorf("oidc: client assertion keys are not supported")
}

func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	if slices.Contains(scopes, oidc.ScopeOpenID) {
		return []string{oidc.ScopeOpenID}, nil
	}
	return nil, nil
}

func (s *Storage) Health(ctx context.Context) error { return nil }
