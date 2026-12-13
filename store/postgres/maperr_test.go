package postgres

import (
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
		{"23505 known constraint", &pgconn.PgError{Code: "23505", ConstraintName: "uq_users_email_normalized_active", Message: "dup"}, store.ErrEmailExists},
		{"23505 unknown constraint", &pgconn.PgError{Code: "23505", ConstraintName: "uq_totp_secrets_user", Message: "dup"}, store.ErrInternal},
		{"23505 no constraint", &pgconn.PgError{Code: "23505", Message: "dup"}, store.ErrInternal},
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
			// Детали драйвера наружу не утекают.
			if tc.in != nil {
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
