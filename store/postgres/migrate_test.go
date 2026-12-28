package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mastererik/goauth/db"
	"github.com/mastererik/goauth/store"
)

func TestLoadEmbeddedMigrations(t *testing.T) {
	files, err := loadMigrations(db.Migrations)
	if err != nil {
		t.Fatalf("loadMigrations(db.Migrations): %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("migration count = %d, want 2", len(files))
	}
	if files[0].version != "20261212102130" || files[0].description != "init_auth" || len(files[0].statements) != 32 {
		t.Fatalf("first migration = %+v", files[0])
	}
	if files[1].version != "20261217073118" || files[1].description != "add_client_application_type" || len(files[1].statements) != 1 {
		t.Fatalf("second migration = %+v", files[1])
	}
}

func TestLoadMigrationsErrors(t *testing.T) {
	cases := []struct {
		name string
		fs   fstest.MapFS
		want string
	}{
		{
			name: "missing atlas.sum",
			fs:   fstest.MapFS{"001_init.sql": {Data: []byte("CREATE SCHEMA auth;")}},
			want: "atlas.sum",
		},
		{
			name: "invalid filename",
			fs: fstest.MapFS{
				"atlas.sum": {Data: []byte("h1:abc\nbad.sql h1:xyz\n")},
				"bad.sql":   {Data: []byte("SELECT 1;")},
			},
			want: "invalid filename",
		},
		{
			name: "sql missing from atlas.sum",
			fs: fstest.MapFS{
				"atlas.sum":    {Data: []byte("h1:abc\n")},
				"001_init.sql": {Data: []byte("SELECT 1;")},
			},
			want: "missing from atlas.sum",
		},
		{
			name: "atlas.sum entry missing file",
			fs: fstest.MapFS{
				"atlas.sum": {Data: []byte("h1:abc\n001_init.sql h1:xyz\n")},
			},
			want: "file count",
		},
		{
			name: "empty sql statements",
			fs: fstest.MapFS{
				"atlas.sum":    {Data: []byte("h1:abc\n001_init.sql h1:xyz\n")},
				"001_init.sql": {Data: []byte("-- comment only\n")},
			},
			want: "no SQL statements",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadMigrations(tc.fs)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestValidateMigrationOrderAndChecksums(t *testing.T) {
	m1 := migrationFile{version: "20261212102130", filename: "20261212102130_init.sql", hash: "h1"}
	m2 := migrationFile{version: "20261217073118", filename: "20261217073118_second.sql", hash: "h2"}

	if err := validateMigrationOrderAndChecksums([]migrationFile{m1, m2}, map[string]string{"20261212102130": "h1"}); err != nil {
		t.Fatalf("pending second migration rejected: %v", err)
	}
	if err := validateMigrationOrderAndChecksums([]migrationFile{m1, m2}, map[string]string{"20261212102130": "wrong"}); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
	if err := validateMigrationOrderAndChecksums([]migrationFile{m1, m2}, map[string]string{"20261217073118": "h2"}); err == nil || !strings.Contains(err.Error(), "out-of-order") {
		t.Fatalf("expected out-of-order error, got %v", err)
	}
}

func TestSplitSQLStatements(t *testing.T) {
	sql := `
-- leading comment
SELECT 'a;b''c' AS s1;
/* outer /* nested ; comment */ still comment */
SELECT "col;name" FROM auth.users;
DO $fn$ BEGIN PERFORM 'x;y'; END $fn$;
-- trailing comment without statement
`
	stmts, err := splitSQLStatements(sql)
	if err != nil {
		t.Fatalf("splitSQLStatements: %v", err)
	}
	if len(stmts) != 3 {
		t.Fatalf("got %d statements: %#v", len(stmts), stmts)
	}
	if !strings.Contains(stmts[0], "SELECT 'a;b''c'") {
		t.Fatalf("stmt[0] = %q", stmts[0])
	}
	if !strings.Contains(stmts[1], `SELECT "col;name"`) {
		t.Fatalf("stmt[1] = %q", stmts[1])
	}
	if !strings.Contains(stmts[2], "DO $fn$") {
		t.Fatalf("stmt[2] = %q", stmts[2])
	}

	for _, bad := range []string{
		"SELECT 'unterminated;",
		`SELECT "unterminated;`,
		"/* unclosed comment",
		"DO $tag$ SELECT 1;",
	} {
		if _, err := splitSQLStatements(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestUpsertClientValidation(t *testing.T) {
	db := &DB{}
	cases := []store.Client{
		{ClientID: "", RedirectURIs: []string{"https://app.example.com/cb"}},
		{ClientID: "c1", RedirectURIs: nil},
		{ClientID: "c1", RedirectURIs: []string{""}},
		{ClientID: "c1", RedirectURIs: []string{"https://app.example.com/cb"}, PostLogoutRedirectURIs: []string{""}},
		{ClientID: "c1", RedirectURIs: []string{"https://app.example.com/cb"}, ApplicationType: "desktop"},
	}
	for i, c := range cases {
		err := db.UpsertClient(context.Background(), c)
		if !errors.Is(err, store.ErrInvalidInput) {
			t.Fatalf("case %d: got %v, want ErrInvalidInput", i, err)
		}
	}
}
