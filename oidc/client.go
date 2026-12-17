// Клиент OP из store.Client: схема auth.clients задаёт application_type
// (web/native), но не имеет колонок auth_method/secret/grant_types
// (публичные клиенты), поэтому все клиенты имеют auth_method=none,
// только authorization_code и refresh_token, PKCE обязателен
// (проверяется ещё жёстче в CreateAuthRequest). Confidential-клиентов
// с секретами схема не выражает.
package oidc

import (
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/mastererik/goauth/store"
)

var _ op.Client = (*opClient)(nil)

type opClient struct {
	c             store.Client
	loginURL      string
	idTokenTTL    time.Duration
	extraAllowed  map[string]bool
	allowedScopes map[string]bool
}

func newOPClient(c store.Client, loginURL string, idTokenTTL time.Duration, extraScopes map[string]bool) *opClient {
	allowed := map[string]bool{
		oidc.ScopeOpenID:        true,
		oidc.ScopeProfile:       true,
		oidc.ScopeEmail:         true,
		oidc.ScopeOfflineAccess: true,
	}
	cl := &opClient{c: c, loginURL: loginURL, idTokenTTL: idTokenTTL, allowedScopes: allowed, extraAllowed: extraScopes}
	for s := range extraScopes {
		allowed[s] = true
	}
	return cl
}

func (c *opClient) GetID() string { return c.c.ClientID }

func (c *opClient) RedirectURIs() []string {
	return append([]string(nil), c.c.RedirectURIs...)
}

func (c *opClient) PostLogoutRedirectURIs() []string {
	return append([]string(nil), c.c.PostLogoutRedirectURIs...)
}

func (c *opClient) ApplicationType() op.ApplicationType {
	if c.c.ApplicationType == "native" {
		return op.ApplicationTypeNative
	}
	return op.ApplicationTypeWeb
}

func (c *opClient) AuthMethod() oidc.AuthMethod { return oidc.AuthMethodNone }

func (c *opClient) ResponseTypes() []oidc.ResponseType {
	// Только authorization_code: implicit/hybrid не поддерживаем (дискавери
	// zitadel при этом всё равно рекламирует id_token — ограничение библиотеки).
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

func (c *opClient) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
}

func (c *opClient) LoginURL(requestID string) string {
	sep := "?"
	if strings.Contains(c.loginURL, "?") {
		sep = "&"
	}
	return c.loginURL + sep + "request_id=" + url.QueryEscape(requestID)
}

func (c *opClient) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }

func (c *opClient) IDTokenLifetime() time.Duration { return c.idTokenTTL }

func (c *opClient) DevMode() bool { return false }

func (c *opClient) RestrictAdditionalIdTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return append([]string(nil), scopes...) }
}

func (c *opClient) RestrictAdditionalAccessTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return append([]string(nil), scopes...) }
}

func (c *opClient) IsScopeAllowed(scope string) bool { return c.allowedScopes[scope] }

func (c *opClient) IDTokenUserinfoClaimsAssertion() bool { return true }

func (c *opClient) ClockSkew() time.Duration { return 0 }
