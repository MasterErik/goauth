package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mastererik/goauth/store"
)

// TestMapErr: распознанные ошибки драйвера → доменные sentinel'ы;
// всё прочее — ErrInternal без деталей драйвера (код, констрейнт,
// текст PgError наружу не идут).
func TestMapErr(t *testing.T) {
	tests := []struct {
		name    string
		in      error
		wantErr error
	}{
		{"nil", nil, nil},
		{"context deadline exceeded", fmt.Errorf("wrap: %w", context.DeadlineExceeded), context.DeadlineExceeded},
		{"context canceled", fmt.Errorf("wrap: %w", context.Canceled), context.Canceled},
		{"23505 known constraint", &pgconn.PgError{Code: "23505", ConstraintName: "uq_users_email_normalized_active", Message: "dup"}, store.ErrEmailExists},
		{"23505 unknown constraint", &pgconn.PgError{Code: "23505", ConstraintName: "uq_totp_secrets_user", Message: "dup"}, store.ErrConflict},
		{"23505 no constraint", &pgconn.PgError{Code: "23505", Message: "dup"}, store.ErrConflict},
		{"23514 check violation", &pgconn.PgError{Code: "23514", ConstraintName: "chk_oauth_codes_ttl", Message: "check"}, store.ErrInvalidInput},
		{"23503 fk violation", &pgconn.PgError{Code: "23503", ConstraintName: "fk_sessions_sub", Message: "fk"}, store.ErrConflict},
		{"other pg code", &pgconn.PgError{Code: "42P01", Message: "relation missing"}, store.ErrInternal},
		{"arbitrary driver error", fmt.Errorf("conn busy"), store.ErrInternal},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := mapErr(tc.in)
			if tc.wantErr == nil {
				if got != nil {
					t.Fatalf("mapErr(nil) = %v, want nil", got)
				}
				return
			}
			if !errors.Is(got, tc.wantErr) {
				t.Fatalf("mapErr: got %v, want errors.Is(%v)", got, tc.wantErr)
			}
			// Детали драйвера наружу не утекают (кроме context-ошибок).
			if tc.in != nil && !errors.Is(tc.wantErr, context.DeadlineExceeded) && !errors.Is(tc.wantErr, context.Canceled) {
				if got.Error() != tc.wantErr.Error() && !errors.Is(got, store.ErrInternal) {
					t.Fatalf("unexpected wrapping: %v", got)
				}
				var pgErr *pgconn.PgError
				if errors.As(got, &pgErr) {
					t.Fatalf("PgError leaked: code=%s constraint=%s", pgErr.Code, pgErr.ConstraintName)
				}
				if tc.in.Error() != "" && got.Error() == tc.in.Error() {
					t.Fatalf("raw driver error passed through: %v", got)
				}
			}
		})
	}
}

func TestInstanceConfigUniqueDriver(t *testing.T) {
	t.Parallel()

	base, err := newMapperConfig()
	if err != nil {
		t.Fatalf("newMapperConfig: %v", err)
	}

	c1 := withDriverName(base, "goauthpgxpool-test-1")
	c2 := withDriverName(base, "goauthpgxpool-test-2")

	src1, ok1 := c1.Source(c1.DefaultSource())
	src2, ok2 := c2.Source(c2.DefaultSource())
	if !ok1 || !ok2 {
		t.Fatalf("expected default sources to exist: ok1=%v ok2=%v", ok1, ok2)
	}
	if src1.Driver != "goauthpgxpool-test-1" {
		t.Errorf("src1.Driver = %q, want goauthpgxpool-test-1", src1.Driver)
	}
	if src2.Driver != "goauthpgxpool-test-2" {
		t.Errorf("src2.Driver = %q, want goauthpgxpool-test-2", src2.Driver)
	}
	if src1.Driver == src2.Driver {
		t.Error("expected distinct driver names per instance")
	}
}
