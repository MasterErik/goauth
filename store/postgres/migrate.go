// Встроенный Atlas-совместимый мигратор: применяет db/migrations/*.sql под
// pg_advisory_lock и фиксирует ревизии в atlas_schema_revisions.atlas_schema_revisions.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	migrationAdvisoryLockID int64 = 918273646
	migratorOperatorVersion       = "goauth-migrator"
)

const ensureAtlasRevisionsDDL = `
CREATE SCHEMA IF NOT EXISTS atlas_schema_revisions;
CREATE TABLE IF NOT EXISTS atlas_schema_revisions.atlas_schema_revisions (
    version character varying NOT NULL,
    description character varying NOT NULL,
    type bigint DEFAULT 2 NOT NULL,
    applied bigint DEFAULT 0 NOT NULL,
    total bigint DEFAULT 0 NOT NULL,
    executed_at timestamp with time zone NOT NULL,
    execution_time bigint NOT NULL,
    error text,
    error_stmt text,
    hash character varying NOT NULL,
    partial_hashes jsonb,
    operator_version character varying NOT NULL,
    CONSTRAINT atlas_schema_revisions_pkey PRIMARY KEY (version)
);`

// MigrationResult описывает итог прогона Migrate.
type MigrationResult struct {
	Applied        []string
	CurrentVersion string
	Total          int
}

type migrationFile struct {
	version     string
	description string
	filename    string
	hash        string
	statements  []string
}

// Migrate применяет неприменённые SQL-миграции из migrationsFS (обычно db.Migrations)
// в транзакциях под advisory-lock PostgreSQL, совместимо с Atlas CLI.
func (db *DB) Migrate(ctx context.Context, migrationsFS fs.FS) (MigrationResult, error) {
	if migrationsFS == nil {
		return MigrationResult{}, errors.New("postgres: migrate: migrations filesystem is required")
	}
	migrations, err := loadMigrations(migrationsFS)
	if err != nil {
		return MigrationResult{}, err
	}

	conn, err := db.pool.Acquire(ctx)
	if err != nil {
		return MigrationResult{}, fmt.Errorf("postgres: migrate acquire conn: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationAdvisoryLockID); err != nil {
		return MigrationResult{}, fmt.Errorf("postgres: migrate acquire lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", migrationAdvisoryLockID) // снимаем session lock перед возвратом в пул
	}()

	if _, err := conn.Exec(ctx, ensureAtlasRevisionsDDL); err != nil {
		return MigrationResult{}, fmt.Errorf("postgres: migrate ensure revisions table: %w", err)
	}

	applied, err := loadAppliedRevisions(ctx, conn)
	if err != nil {
		return MigrationResult{}, err
	}
	if err := validateMigrationOrderAndChecksums(migrations, applied); err != nil {
		return MigrationResult{}, err
	}

	res := MigrationResult{Total: len(migrations)}
	for _, m := range migrations {
		if _, done := applied[m.version]; done {
			res.CurrentVersion = m.version
			continue
		}
		if err := applySingleMigration(ctx, conn, m, len(applied) == 0); err != nil {
			return MigrationResult{}, err
		}
		applied[m.version] = m.hash
		res.Applied = append(res.Applied, m.version)
		res.CurrentVersion = m.version
	}
	return res, nil
}

func loadAppliedRevisions(ctx context.Context, conn *pgxpool.Conn) (map[string]string, error) {
	rows, err := conn.Query(ctx, `SELECT version, hash, COALESCE(error, '') FROM atlas_schema_revisions.atlas_schema_revisions ORDER BY version ASC`)
	if err != nil {
		return nil, fmt.Errorf("postgres: migrate query revisions: %w", err)
	}
	defer rows.Close()

	applied := map[string]string{}
	for rows.Next() {
		var version, hash, revErr string
		if err := rows.Scan(&version, &hash, &revErr); err != nil {
			return nil, fmt.Errorf("postgres: migrate scan revision: %w", err)
		}
		if revErr != "" {
			return nil, fmt.Errorf("postgres: migrate revision %q is in dirty state (%s)", version, revErr)
		}
		applied[version] = hash
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: migrate iterate revisions: %w", err)
	}
	return applied, nil
}

func validateMigrationOrderAndChecksums(migrations []migrationFile, applied map[string]string) error {
	sawMissing := false
	for _, m := range migrations {
		existingHash, done := applied[m.version]
		if !done {
			sawMissing = true
			continue
		}
		if sawMissing {
			return fmt.Errorf("postgres: migrate out-of-order revision %q already applied before earlier pending migrations", m.version)
		}
		if existingHash != m.hash {
			return fmt.Errorf("postgres: migrate checksum mismatch for %q", m.filename)
		}
	}
	return nil
}

func applySingleMigration(ctx context.Context, conn *pgxpool.Conn, m migrationFile, noPriorRevisions bool) error {
	start := time.Now()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres: migrate %s begin: %w", m.version, err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // откат при ошибке до Commit

	for i, stmt := range m.statements {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			var pgErr *pgconn.PgError
			if noPriorRevisions && errors.As(err, &pgErr) && pgErr.Code == "42P06" {
				return fmt.Errorf("postgres: migrate %s statement %d: schema already exists without atlas_schema_revisions: %w", m.version, i+1, err)
			}
			return fmt.Errorf("postgres: migrate %s statement %d: %w", m.version, i+1, err)
		}
	}

	elapsed := time.Since(start).Nanoseconds()
	total := int64(len(m.statements))
	_, err = tx.Exec(ctx, `
INSERT INTO atlas_schema_revisions.atlas_schema_revisions
	(version, description, type, applied, total, executed_at, execution_time, error, error_stmt, hash, partial_hashes, operator_version)
VALUES ($1, $2, 2, $3, $4, now(), $5, '', '', $6, 'null'::jsonb, $7)`,
		m.version, m.description, total, total, elapsed, m.hash, migratorOperatorVersion,
	)
	if err != nil {
		return fmt.Errorf("postgres: migrate %s record revision: %w", m.version, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: migrate %s commit: %w", m.version, err)
	}
	return nil
}

func loadMigrations(migrationsFS fs.FS) ([]migrationFile, error) {
	if _, err := fs.Stat(migrationsFS, "migrations/atlas.sum"); err == nil {
		sub, err := fs.Sub(migrationsFS, "migrations")
		if err != nil {
			return nil, fmt.Errorf("postgres: migrate sub fs: %w", err)
		}
		migrationsFS = sub
	}

	sumRaw, err := fs.ReadFile(migrationsFS, "atlas.sum")
	if err != nil {
		return nil, fmt.Errorf("postgres: migrate read atlas.sum: %w", err)
	}
	sums, err := parseAtlasSum(sumRaw)
	if err != nil {
		return nil, err
	}

	entries, err := fs.ReadDir(migrationsFS, ".")
	if err != nil {
		return nil, fmt.Errorf("postgres: migrate list files: %w", err)
	}

	var files []migrationFile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		version, desc, ok := parseMigrationFilename(entry.Name())
		if !ok {
			return nil, fmt.Errorf("postgres: migrate invalid filename %q", entry.Name())
		}
		hash, ok := sums[entry.Name()]
		if !ok {
			return nil, fmt.Errorf("postgres: migrate %q missing from atlas.sum", entry.Name())
		}
		sqlBytes, err := fs.ReadFile(migrationsFS, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("postgres: migrate read %q: %w", entry.Name(), err)
		}
		stmts, err := splitSQLStatements(string(sqlBytes))
		if err != nil {
			return nil, fmt.Errorf("postgres: migrate parse %q: %w", entry.Name(), err)
		}
		if len(stmts) == 0 {
			return nil, fmt.Errorf("postgres: migrate %q has no SQL statements", entry.Name())
		}
		files = append(files, migrationFile{
			version:     version,
			description: desc,
			filename:    entry.Name(),
			hash:        hash,
			statements:  stmts,
		})
	}
	if len(files) != len(sums) {
		return nil, fmt.Errorf("postgres: migrate file count (%d) does not match atlas.sum entries (%d)", len(files), len(sums))
	}
	sort.Slice(files, func(i, j int) bool { return files[i].version < files[j].version })
	return files, nil
}

func parseAtlasSum(raw []byte) (map[string]string, error) {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var headerSeen bool
	sums := map[string]string{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !headerSeen {
			if !strings.HasPrefix(line, "h1:") || len(line) <= 3 {
				return nil, errors.New("postgres: migrate invalid atlas.sum header")
			}
			headerSeen = true
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || !strings.HasPrefix(fields[1], "h1:") || len(fields[1]) <= 3 {
			return nil, fmt.Errorf("postgres: migrate invalid atlas.sum entry %q", line)
		}
		name := fields[0]
		if _, dup := sums[name]; dup {
			return nil, fmt.Errorf("postgres: migrate duplicate atlas.sum entry %q", name)
		}
		sums[name] = strings.TrimPrefix(fields[1], "h1:")
	}
	if !headerSeen {
		return nil, errors.New("postgres: migrate empty atlas.sum")
	}
	return sums, nil
}

func parseMigrationFilename(name string) (version, desc string, ok bool) {
	base, hasExt := strings.CutSuffix(name, ".sql")
	if !hasExt {
		return "", "", false
	}
	ver, description, found := strings.Cut(base, "_")
	if !found || ver == "" || description == "" {
		return "", "", false
	}
	for i := 0; i < len(ver); i++ {
		if ver[i] < '0' || ver[i] > '9' {
			return "", "", false
		}
	}
	return ver, description, true
}

func splitSQLStatements(sqlText string) ([]string, error) {
	var stmts []string
	var buf strings.Builder
	hasCode := false
	i := 0
	n := len(sqlText)

	for i < n {
		ch := sqlText[i]

		// Line comment -- ...
		if ch == '-' && i+1 < n && sqlText[i+1] == '-' {
			end := strings.IndexByte(sqlText[i+2:], '\n')
			if end < 0 {
				buf.WriteString(sqlText[i:])
				i = n
			} else {
				buf.WriteString(sqlText[i : i+2+end+1])
				i += 2 + end + 1
			}
			continue
		}

		// Block comment /* ... */ (PostgreSQL supports nesting).
		if ch == '/' && i+1 < n && sqlText[i+1] == '*' {
			depth := 1
			buf.WriteString("/*")
			i += 2
			for i < n && depth > 0 {
				if sqlText[i] == '/' && i+1 < n && sqlText[i+1] == '*' {
					depth++
					buf.WriteString("/*")
					i += 2
					continue
				}
				if sqlText[i] == '*' && i+1 < n && sqlText[i+1] == '/' {
					depth--
					buf.WriteString("*/")
					i += 2
					continue
				}
				buf.WriteByte(sqlText[i])
				i++
			}
			if depth != 0 {
				return nil, errors.New("unclosed block comment")
			}
			continue
		}

		// Single-quoted string literal '...' or double-quoted identifier "...".
		if ch == '\'' || ch == '"' {
			hasCode = true
			quote := ch
			buf.WriteByte(ch)
			i++
			closed := false
			for i < n {
				c := sqlText[i]
				buf.WriteByte(c)
				i++
				if c == quote {
					if i < n && sqlText[i] == quote {
						buf.WriteByte(sqlText[i])
						i++
						continue
					}
					closed = true
					break
				}
			}
			if !closed {
				return nil, fmt.Errorf("unclosed %c quote", quote)
			}
			continue
		}

		// Dollar-quoted string $tag$...$tag$.
		if ch == '$' {
			if tag, ok := parseDollarTag(sqlText[i:]); ok {
				hasCode = true
				buf.WriteString(tag)
				i += len(tag)
				end := strings.Index(sqlText[i:], tag)
				if end < 0 {
					return nil, fmt.Errorf("unclosed dollar-quoted string %s", tag)
				}
				buf.WriteString(sqlText[i : i+end+len(tag)])
				i += end + len(tag)
				continue
			}
		}

		if ch == ';' {
			if hasCode {
				if stmt := strings.TrimSpace(buf.String()); stmt != "" {
					stmts = append(stmts, stmt)
				}
			}
			buf.Reset()
			hasCode = false
			i++
			continue
		}

		if ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
			hasCode = true
		}
		buf.WriteByte(ch)
		i++
	}

	if hasCode {
		if stmt := strings.TrimSpace(buf.String()); stmt != "" {
			stmts = append(stmts, stmt)
		}
	}
	return stmts, nil
}

func parseDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	if !isDollarTagStart(s[1]) {
		return "", false
	}
	for i := 2; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1], true
		}
		if !isDollarTagChar(s[i]) {
			return "", false
		}
	}
	return "", false
}

func isDollarTagStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isDollarTagChar(b byte) bool {
	return isDollarTagStart(b) || (b >= '0' && b <= '9')
}
