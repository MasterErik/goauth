package oidc

import (
	"context"
	"testing"
	"time"
)

func TestAuthReqStoreBoundedEviction(t *testing.T) {
	a := newAuthReqStore()
	if a.maxEntries != maxAuthReqs || maxAuthReqs != 2048 {
		t.Fatalf("default maxEntries = %d, want %d (2048)", a.maxEntries, maxAuthReqs)
	}
	a.maxEntries = 3

	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ttl := 10 * time.Minute

	s1 := &authRequestState{id: "r1", createdAt: base}
	s2 := &authRequestState{id: "r2", createdAt: base.Add(time.Second)}
	s3 := &authRequestState{id: "r3", createdAt: base.Add(2 * time.Second)}
	a.add(s1, base, ttl)
	a.putCode("c1", "r1")
	a.add(s2, base.Add(time.Second), ttl)
	a.putCode("c2", "r2")
	a.add(s3, base.Add(2*time.Second), ttl)
	a.putCode("c3", "r3")

	// Все 3 живы: добавление 4-й записи вытесняет самую старую (r1) и её код (c1).
	s4 := &authRequestState{id: "r4", createdAt: base.Add(3 * time.Second)}
	a.add(s4, base.Add(3*time.Second), ttl)
	if len(a.pending) != 3 {
		t.Fatalf("len(pending) = %d, want 3", len(a.pending))
	}
	if _, ok := a.get("r1"); ok {
		t.Fatal("oldest entry r1 must be evicted")
	}
	if _, ok := a.codeRequestID("c1"); ok {
		t.Fatal("code c1 for evicted r1 must be removed")
	}
	for _, id := range []string{"r2", "r3", "r4"} {
		if _, ok := a.get(id); !ok {
			t.Fatalf("live entry %s must remain", id)
		}
	}

	// Сначала чистятся истёкшие: продвигаем время за TTL r2 (r3 и r4 ещё живы).
	now := base.Add(ttl + time.Second + time.Millisecond)
	s5 := &authRequestState{id: "r5", createdAt: now}
	a.putIfAbsent(s5, now, ttl)
	if len(a.pending) != 3 {
		t.Fatalf("len(pending) after expired purge = %d, want 3", len(a.pending))
	}
	if _, ok := a.get("r2"); ok {
		t.Fatal("expired entry r2 must be purged")
	}
	if _, ok := a.codeRequestID("c2"); ok {
		t.Fatal("code c2 for expired r2 must be purged")
	}
	for _, id := range []string{"r3", "r4", "r5"} {
		if _, ok := a.get(id); !ok {
			t.Fatalf("live entry %s must survive", id)
		}
	}
}

func TestRefreshMetaStoreBoundedEviction(t *testing.T) {
	r := newRefreshMetaStore()
	if r.maxEntries != maxRefreshMeta || maxRefreshMeta != 2048 {
		t.Fatalf("default maxEntries = %d, want %d (2048)", r.maxEntries, maxRefreshMeta)
	}
	r.maxEntries = 3

	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	r.put("h1", &refreshMeta{subject: "s1", expiresAt: base.Add(1 * time.Minute)}, base)
	r.put("h2", &refreshMeta{subject: "s2", expiresAt: base.Add(2 * time.Minute)}, base)
	r.put("h3", &refreshMeta{subject: "s3", expiresAt: base.Add(3 * time.Minute)}, base)

	// Все живы -> вытесняется h1 (самый ранний expiresAt).
	r.put("h4", &refreshMeta{subject: "s4", expiresAt: base.Add(4 * time.Minute)}, base)
	if len(r.m) != 3 {
		t.Fatalf("len(m) = %d, want 3", len(r.m))
	}
	if _, ok := r.get("h1"); ok {
		t.Fatal("oldest refresh meta h1 must be evicted")
	}

	// h2 истёк -> putIfAbsent чистит h2, оставляя живые h3 и h4.
	now := base.Add(2*time.Minute + time.Second)
	r.putIfAbsent("h5", &refreshMeta{subject: "s5", expiresAt: now.Add(5 * time.Minute)}, now)
	if len(r.m) != 3 {
		t.Fatalf("len(m) = %d, want 3", len(r.m))
	}
	if _, ok := r.get("h2"); ok {
		t.Fatal("expired h2 must be purged")
	}
	for _, k := range []string{"h3", "h4", "h5"} {
		if _, ok := r.get(k); !ok {
			t.Fatalf("live %s must survive", k)
		}
	}
}

func TestAccessMetaStoreBoundedEviction(t *testing.T) {
	a := newAccessMetaStore()
	if a.maxEntries != maxAccessMeta || maxAccessMeta != 4096 {
		t.Fatalf("default maxEntries = %d, want %d (4096)", a.maxEntries, maxAccessMeta)
	}
	a.maxEntries = 3

	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	a.put("j1", &accessMeta{subject: "s1", expiresAt: base.Add(1 * time.Minute)}, base)
	a.put("j2", &accessMeta{subject: "s2", expiresAt: base.Add(2 * time.Minute)}, base)
	a.put("j3", &accessMeta{subject: "s3", expiresAt: base.Add(3 * time.Minute)}, base)

	a.put("j4", &accessMeta{subject: "s4", expiresAt: base.Add(4 * time.Minute)}, base)
	if len(a.m) != 3 {
		t.Fatalf("len(m) = %d, want 3", len(a.m))
	}
	if _, ok := a.get("j1"); ok {
		t.Fatal("oldest access meta j1 must be evicted")
	}

	now := base.Add(2*time.Minute + time.Second)
	a.putIfAbsent("j5", &accessMeta{subject: "s5", expiresAt: now.Add(5 * time.Minute)}, now)
	if len(a.m) != 3 {
		t.Fatalf("len(m) = %d, want 3", len(a.m))
	}
	if _, ok := a.get("j2"); ok {
		t.Fatal("expired j2 must be purged")
	}
	for _, k := range []string{"j3", "j4", "j5"} {
		if _, ok := a.get(k); !ok {
			t.Fatalf("live %s must survive", k)
		}
	}
}

func TestUsedCodeStoreBoundedEviction(t *testing.T) {
	u := newUsedCodeStore()
	if u.maxEntries != maxUsedCodes || maxUsedCodes != 4096 {
		t.Fatalf("default maxEntries = %d, want %d (4096)", u.maxEntries, maxUsedCodes)
	}
	u.maxEntries = 3

	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	u.put("u1", usedCode{familyID: "f1", usedAt: base, expiresAt: base.Add(1 * time.Minute)}, base)
	u.put("u2", usedCode{familyID: "f2", usedAt: base.Add(time.Second), expiresAt: base.Add(2 * time.Minute)}, base)
	u.put("u3", usedCode{familyID: "f3", usedAt: base.Add(2 * time.Second), expiresAt: base.Add(3 * time.Minute)}, base)

	u.put("u4", usedCode{familyID: "f4", usedAt: base.Add(3 * time.Second), expiresAt: base.Add(4 * time.Minute)}, base)
	if len(u.m) != 3 {
		t.Fatalf("len(m) = %d, want 3", len(u.m))
	}
	if _, ok := u.get("u1"); ok {
		t.Fatal("oldest used code u1 must be evicted")
	}

	now := base.Add(2*time.Minute + time.Second)
	u.put("u5", usedCode{familyID: "f5", usedAt: now, expiresAt: now.Add(5 * time.Minute)}, now)
	if len(u.m) != 3 {
		t.Fatalf("len(m) = %d, want 3", len(u.m))
	}
	if _, ok := u.get("u2"); ok {
		t.Fatal("expired u2 must be purged")
	}
	for _, k := range []string{"u3", "u4", "u5"} {
		if _, ok := u.get(k); !ok {
			t.Fatalf("live %s must survive", k)
		}
	}
}

func TestCreateAccessTokenPurgesExpiredAccessMeta(t *testing.T) {
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	now := base
	s := newStorage(normalizedConfig{
		now:        func() time.Time { return now },
		authReqTTL: 10 * time.Minute,
		accessTTL:  15 * time.Minute,
		audience:   "test-aud",
	})
	ctx := context.Background()

	jti1, _, err := s.CreateAccessToken(ctx, &authRequestState{id: "r1", subject: "sub-1"})
	if err != nil {
		t.Fatalf("CreateAccessToken 1: %v", err)
	}
	if _, ok := s.access.get(jti1); !ok {
		t.Fatal("jti1 must be cached")
	}

	// Сдвигаем время за TTL jti1 и выпускаем новый access token без refresh.
	now = base.Add(16 * time.Minute)
	jti2, _, err := s.CreateAccessToken(ctx, &authRequestState{id: "r2", subject: "sub-2"})
	if err != nil {
		t.Fatalf("CreateAccessToken 2: %v", err)
	}
	if _, ok := s.access.get(jti1); ok {
		t.Fatal("expired jti1 must be purged by CreateAccessToken")
	}
	if _, ok := s.access.get(jti2); !ok {
		t.Fatal("fresh jti2 must be cached")
	}
}
