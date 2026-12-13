package web

import (
	"net/http"
	"strings"
	"testing"
)

// postToken отправляет form-POST на /oauth/token и возвращает статус.
func postToken(t *testing.T, env *webEnv, clientID string) int {
	t.Helper()
	form := "grant_type=authorization_code&code=x"
	if clientID != "" {
		form += "&client_id=" + clientID
	}
	req, err := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth/token", strings.NewReader(form))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("token post: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// floodToken шлёт n запросов и возвращает количество 429.
func floodToken(t *testing.T, env *webEnv, clientID string, n int) int {
	t.Helper()
	hit := 0
	for i := 0; i < n; i++ {
		if postToken(t, env, clientID) == http.StatusTooManyRequests {
			hit++
		}
	}
	return hit
}

// TestTokenRateLimitMissingClientID: запросы без client_id не открывают
// нелимитированный путь — fallback-бакет ('client:unknown|IP') тоже
// исчерпывается и начинает отдавать 429.
func TestTokenRateLimitMissingClientID(t *testing.T) {
	tests := []struct {
		name      string
		clientIDs []string // что слать в форме; пустая строка = поля нет
	}{
		{"field absent", []string{""}},
		{"field empty", []string{"", "", ""}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newWebEnv(t)
			// Больше burst (100) запросов без client_id: бакет неизвестных
			// обязан упереться в лимит.
			if hit := floodToken(t, env, tc.clientIDs[0], 130); hit == 0 {
				t.Fatalf("missing client_id flood: limiter never fired (429 count 0)")
			}
		})
	}
}

// TestTokenRateLimitIndependentBuckets: валидный client_id имеет свой
// бакет и не страдает от исчерпанного fallback-бакета.
func TestTokenRateLimitIndependentBuckets(t *testing.T) {
	env := newWebEnv(t)
	// Исчерпываем fallback-бакет.
	if hit := floodToken(t, env, "", 130); hit == 0 {
		t.Fatalf("unknown bucket never fired")
	}
	// Валидный client_id: 429 быть не должно (лимитер пропускает; сам
	// эндпоинт отвечает 4xx invalid_request на несуществующий код).
	for i := 0; i < 5; i++ {
		if st := postToken(t, env, testClientID); st == http.StatusTooManyRequests {
			t.Fatalf("valid client_id throttled by exhausted unknown bucket (iter %d)", i)
		}
	}
}

// TestTokenRateLimitDistinctClients: у разных client_id независимые бакеты —
// исчерпание квоты одного не троттлит другого.
func TestTokenRateLimitDistinctClients(t *testing.T) {
	env := newWebEnv(t)
	const a, b = "client-a", "client-b"
	if hit := floodToken(t, env, a, 130); hit == 0 {
		t.Fatalf("client-a bucket never fired")
	}
	for i := 0; i < 5; i++ {
		if st := postToken(t, env, b); st == http.StatusTooManyRequests {
			t.Fatalf("client-b throttled after client-a exhaustion (iter %d)", i)
		}
	}
}

// postTokenCT отправляет POST /oauth/token с заданными Content-Type, телом
// и client_id в query (queryID пуст — параметра нет); возвращает статус.
func postTokenCT(t *testing.T, env *webEnv, contentType, body, queryID string) int {
	t.Helper()
	url := env.srv.URL + "/oauth/token"
	if queryID != "" {
		url += "?client_id=" + queryID
	}
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("token post: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestTokenEndpointOversizedNonForm413: POST /token с не-form Content-Type
// и oversized телом тоже получает 413 (защита безусловна, не только
// application/x-www-form-urlencoded).
func TestTokenEndpointOversizedNonForm413(t *testing.T) {
	envs := []struct{ name, ct string }{
		{"text/plain", "text/plain"},
		{"no content-type", ""},
	}
	for _, tc := range envs {
		t.Run(tc.name, func(t *testing.T) {
			env := newWebEnv(t)
			body := strings.Repeat("x", 64<<10)
			if st := postTokenCT(t, env, tc.ct, body, ""); st != http.StatusRequestEntityTooLarge {
				t.Fatalf("non-form oversized: status %d, want %d", st, http.StatusRequestEntityTooLarge)
			}
		})
	}
}

// TestTokenRateLimitQueryClientID: client_id в query при не-form CT
// (или отсутствующем Content-Type) тоже лимитируется — раньше гейт
// зависел от form Content-Type, и query-случай обходил лимит.
func TestTokenRateLimitQueryClientID(t *testing.T) {
	env := newWebEnv(t)
	hit := 0
	for i := 0; i < 130; i++ {
		if st := postTokenCT(t, env, "text/plain", "grant_type=authorization_code", "query-client"); st == http.StatusTooManyRequests {
			hit++
		}
	}
	if hit == 0 {
		t.Fatalf("query client_id flood: limiter never fired (429 count 0)")
	}
}
