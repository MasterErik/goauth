package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHealthcheckURL(t *testing.T) {
	cases := []struct {
		name string
		addr string
		want string
	}{
		{"empty default", "", "http://127.0.0.1:8080/healthz"},
		{"whitespace default", "   ", "http://127.0.0.1:8080/healthz"},
		{"colon port", ":8080", "http://127.0.0.1:8080/healthz"},
		{"wildcard ipv4", "0.0.0.0:8080", "http://127.0.0.1:8080/healthz"},
		{"wildcard ipv6", "[::]:8080", "http://127.0.0.1:8080/healthz"},
		{"loopback ipv4", "127.0.0.1:8080", "http://127.0.0.1:8080/healthz"},
		{"localhost custom port", "localhost:9090", "http://127.0.0.1:9090/healthz"},
		{"ipv6 loopback custom port", "[::1]:9443", "http://127.0.0.1:9443/healthz"},
		{"trimmed custom port", " 0.0.0.0:7070 ", "http://127.0.0.1:7070/healthz"},
		{"invalid addr fallback", "not-a-host-port", "http://127.0.0.1:8080/healthz"},
		{"port zero fallback", ":0", "http://127.0.0.1:8080/healthz"},
		{"port out of range fallback", ":65536", "http://127.0.0.1:8080/healthz"},
		{"non-numeric port fallback", ":abc", "http://127.0.0.1:8080/healthz"},
		{"injected userinfo fallback", ":8080@evil.example", "http://127.0.0.1:8080/healthz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := healthcheckURL(tc.addr); got != tc.want {
				t.Fatalf("healthcheckURL(%q) = %q, want %q", tc.addr, got, tc.want)
			}
		})
	}
}

func newIPv4TestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestRunHealthcheck(t *testing.T) {
	t.Run("200 OK succeeds", func(t *testing.T) {
		var sawMethod, sawPath string
		srv := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawMethod = r.Method
			sawPath = r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		if err := runHealthcheck(srv.Listener.Addr().String()); err != nil {
			t.Fatalf("runHealthcheck() unexpected error: %v", err)
		}
		if sawMethod != http.MethodGet || sawPath != "/healthz" {
			t.Fatalf("probe saw %s %s, want GET /healthz", sawMethod, sawPath)
		}
	})

	t.Run("503 returns error", func(t *testing.T) {
		srv := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("unavailable"))
		}))
		if err := runHealthcheck(srv.Listener.Addr().String()); err == nil {
			t.Fatal("runHealthcheck() = nil on 503, want error")
		}
	})

	t.Run("302 redirect is not followed and fails", func(t *testing.T) {
		var followed atomic.Bool
		srv := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				http.Redirect(w, r, "/ok", http.StatusFound)
				return
			}
			followed.Store(true)
			w.WriteHeader(http.StatusOK)
		}))
		if err := runHealthcheck(srv.Listener.Addr().String()); err == nil {
			t.Fatal("runHealthcheck() = nil on 302 redirect, want error")
		}
		if followed.Load() {
			t.Fatal("runHealthcheck followed redirect to /ok")
		}
	})

	t.Run("unreachable server returns error", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		if err := runHealthcheck(addr); err == nil {
			t.Fatal("runHealthcheck() = nil on closed port, want error")
		}
	})

	t.Run("slow server times out", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		srv := newIPv4TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		if err := runHealthcheckWithTimeout(srv.Listener.Addr().String(), 50*time.Millisecond); err == nil {
			t.Fatal("runHealthcheckWithTimeout() = nil on slow server, want timeout error")
		}
	})
}

func TestNewHTTPServerMaxHeaderBytes(t *testing.T) {
	cfg := Config{
		HTTPAddr:          ":8080",
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	srv := newHTTPServer(cfg, http.NewServeMux())
	if srv.MaxHeaderBytes != 32<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want %d (32 KiB)", srv.MaxHeaderBytes, 32<<10)
	}
}
