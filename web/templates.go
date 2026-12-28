// Разбор встроенных шаблонов. Данные страницы — pageData; все шаблоны
// разделяют head/foot из base.html. Без inline-скриптов и CDN (CSP
// default-src 'none', style-src 'self').
package web

import (
	"context"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

const healthCheckTimeout = 2 * time.Second

type templates struct {
	tpl      *template.Template
	styleCSS []byte
}

type linkedIdentityView struct {
	Provider string
	Label    string
}

type loginBlock struct {
	IsEmail  bool
	OAuthIDs []string
}

type pageData struct {
	Title      string
	Flash      string
	FlashClass string

	// login
	RequestID      string
	ClientID       string
	Scopes         string
	OAuthProviders []string
	LoginBlocks    []loginBlock
	LoginLayout    string
	EmailEnabled   bool

	// 2FA
	Challenge string

	// reset confirm
	Token string

	// message
	Text string
	Next string

	// profile
	Email            string
	HasEmail         bool
	EmailVerified    bool
	CanLinkOAuth     bool
	TotpEnabled      bool
	LinkedIdentities []linkedIdentityView
	LinkedMap        map[string]bool

	// totp
	Secret      string
	OTPAuthURL  string
	BackupCodes []string
}

func providerLabel(id string) string {
	switch id {
	case "google":
		return "Google"
	case "github":
		return "GitHub"
	case "telegram":
		return "Telegram"
	default:
		return id
	}
}

func providerClass(id string) string {
	switch id {
	case "google", "github", "telegram":
		return id
	default:
		return "default"
	}
}

func parseTemplates() (*templates, error) {
	tpl, err := template.New("").Funcs(template.FuncMap{
		"providerLabel": providerLabel,
		"providerClass": providerClass,
		"pathEscape":    url.PathEscape,
		"queryEscape":   url.QueryEscape,
	}).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	styleCSS, err := templateFS.ReadFile("assets/style.css")
	if err != nil {
		return nil, fmt.Errorf("read style.css: %w", err)
	}
	return &templates{tpl: tpl, styleCSS: styleCSS}, nil
}

// render пишет страницу шаблоном name.
func (t *templates) render(w io.Writer, name string, data pageData) error {
	return t.tpl.ExecuteTemplate(w, name, data)
}

func (s *Server) newLoginPageData() pageData {
	return pageData{
		Title:          "Вход",
		OAuthProviders: s.cfg.oauthProviders,
		LoginBlocks:    buildLoginBlocks(s.cfg.authProviders, s.cfg.loginLayout),
		LoginLayout:    s.cfg.loginLayout,
		EmailEnabled:   s.cfg.emailEnabled,
	}
}

func buildLoginBlocks(authProviders []string, layout string) []loginBlock {
	if layout == LayoutProvidersFirst {
		var oauth []string
		hasEmail := false
		for _, id := range authProviders {
			if id == ProviderEmail {
				hasEmail = true
			} else {
				oauth = append(oauth, id)
			}
		}
		var blocks []loginBlock
		if len(oauth) > 0 {
			blocks = append(blocks, loginBlock{OAuthIDs: oauth})
		}
		if hasEmail {
			blocks = append(blocks, loginBlock{IsEmail: true})
		}
		return blocks
	}
	var blocks []loginBlock
	var curOAuth []string
	flushOAuth := func() {
		if len(curOAuth) > 0 {
			blocks = append(blocks, loginBlock{OAuthIDs: curOAuth})
			curOAuth = nil
		}
	}
	for _, id := range authProviders {
		if id == ProviderEmail {
			flushOAuth()
			blocks = append(blocks, loginBlock{IsEmail: true})
		} else {
			curOAuth = append(curOAuth, id)
		}
	}
	flushOAuth()
	return blocks
}

func (s *Server) renderPage(w http.ResponseWriter, status int, name string, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tpl.render(w, name, data); err != nil {
		// Заголовок уже отправлен: логируем и прекращаем запись.
		slog.Error("web: render template failed", "template", name, "err", err)
	}
}

func (s *Server) assetStylesheet(w http.ResponseWriter, r *http.Request) {
	if s.tpl == nil || len(s.tpl.styleCSS) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(s.tpl.styleCSS)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, http.StatusNotFound, "message.html", pageData{
		Title: "Не найдено", Text: "Страница не найдена.", Next: "/login",
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if check := s.cfg.cfg.HealthCheck; check != nil {
		ctx, cancel := context.WithTimeout(r.Context(), healthCheckTimeout)
		defer cancel()
		if err := check(ctx); err != nil {
			slog.Warn("health check failed")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("unavailable"))
			return
		}
	}
	_, _ = w.Write([]byte("ok"))
}
