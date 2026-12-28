// Package postgres — реализация интерфейсов store на PostgreSQL:
// juice (XML-мапперы) поверх database/sql, адаптер соединений — pgxpool
// через stdlib.GetPoolConnector. Параметризованные запросы, каждая операция
// с context и таймаутом, многошаговые изменения — в одной транзакции.
// Схема auth — db/schema.sql.
package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"iter"
	"sync/atomic"
	"time"

	"github.com/go-juicedev/juice"
	jdriver "github.com/go-juicedev/juice/driver"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/mastererik/goauth/store"
)

// Имя database/sql-драйвера, под которым регистрируется адаптер pgxpool.
const poolDriverName = "goauthpgxpool"

// queryTimeout — таймаут одного запроса к БД (docs/database.md).
const queryTimeout = 5 * time.Second

// TTL одноразовых email-токенов.
const (
	emailTokenConfirmTTL = 24 * time.Hour
	emailTokenResetTTL   = time.Hour
)

// tokenEntropy — байтов энтропии в сырых токенах/sub/family_id.
const tokenEntropy = 32

// Ёмкость кэшей prepared statements и описаний pgx на соединение:
// у нас ~55 статических SQL-запросов в XML-мапперах, 64 достаточно вместо дефолта 512.
const (
	statementCacheCapacity   = 64
	descriptionCacheCapacity = 64
)

var nextDriverID atomic.Uint64

// instanceDriver привязывает конкретный *pgxpool.Pool к уникальному имени
// драйвера в database/sql и juice/driver, чтобы повторные вызовы Open не
// перезаписывали глобальный коннектор.
type instanceDriver struct {
	connector driver.Connector
}

func (d *instanceDriver) Open(string) (driver.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return d.connector.Connect(ctx)
}

func (d *instanceDriver) OpenConnector(string) (driver.Connector, error) {
	return d.connector, nil
}

// registerInstanceDriver регистрирует per-instance адаптер в database/sql
// и одноимённый драйвер трансляции плейсхолдеров в juice/driver.
func registerInstanceDriver(c driver.Connector) string {
	name := fmt.Sprintf("%s-%d", poolDriverName, nextDriverID.Add(1))
	sql.Register(name, &instanceDriver{connector: c})
	jdriver.Register(name, &jdriver.PostgresDriver{})
	return name
}

// instanceConfig подменяет Driver в источниках juice.Configuration на
// уникальное имя драйвера текущего экземпляра DB.
type instanceConfig struct {
	juice.Configuration
	driverName string
}

func withDriverName(base juice.Configuration, driverName string) juice.Configuration {
	return &instanceConfig{Configuration: base, driverName: driverName}
}

func (c *instanceConfig) Source(name string) (juice.Source, bool) {
	s, ok := c.Configuration.Source(name)
	if !ok {
		return juice.Source{}, false
	}
	s.Driver = c.driverName
	return s, true
}

func (c *instanceConfig) Sources() iter.Seq2[string, juice.Source] {
	return func(yield func(string, juice.Source) bool) {
		for name, s := range c.Configuration.Sources() {
			s.Driver = c.driverName
			if !yield(name, s) {
				return
			}
		}
	}
}

// PoolConfig — параметры pgxpool (значения по умолчанию из плана:
// MaxConns 3, MinConns 0, MaxConnIdleTime 1m, HealthCheckPeriod 5m.
type PoolConfig struct {
	MaxConns          int32
	MinConns          int32
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
}

func (c PoolConfig) withDefaults() PoolConfig {
	if c.MaxConns <= 0 {
		c.MaxConns = 3
	}
	if c.MinConns < 0 {
		c.MinConns = 0
	}
	if c.MaxConnIdleTime <= 0 {
		c.MaxConnIdleTime = time.Minute
	}
	if c.HealthCheckPeriod <= 0 {
		c.HealthCheckPeriod = 5 * time.Minute
	}
	return c
}

// DB — PostgreSQL-реализация интерфейсов store. Все методы DB
// удовлетворяют контрактам store.* (assert-ы внизу файла).
type DB struct {
	pool   *pgxpool.Pool
	engine *juice.Engine
}

var (
	_ store.UserStore                = (*DB)(nil)
	_ store.ClientStore              = (*DB)(nil)
	_ store.SessionStore             = (*DB)(nil)
	_ store.EphemeralStore           = (*DB)(nil)
	_ store.KeyStore                 = (*DB)(nil)
	_ store.EmailTokenStore          = (*DB)(nil)
	_ store.RefreshStore             = (*DB)(nil)
	_ store.TotpStore                = (*DB)(nil)
	_ store.FederatedIdentityStore   = (*DB)(nil)
	_ store.SessionToucher           = (*DB)(nil)
	_ store.RuntimeCleaner           = (*DB)(nil)
	_ store.PasswordResetter         = (*DB)(nil)
	_ store.UnverifiedAccountClaimer = (*DB)(nil)
	_ store.VerifiedEmailSetter      = (*DB)(nil)
	_ store.TOTPDisabler             = (*DB)(nil)
)

func applyPoolConfig(poolCfg *pgxpool.Config, cfg PoolConfig) {
	poolCfg.MaxConns = cfg.MaxConns
	poolCfg.MinConns = cfg.MinConns
	poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	poolCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
	poolCfg.ConnConfig.StatementCacheCapacity = statementCacheCapacity
	poolCfg.ConnConfig.DescriptionCacheCapacity = descriptionCacheCapacity
}

// Open поднимает pgxpool по DSN и создаёт juice-движок с XML-мапперами.
// Соединения выделяются из pgxpool; stdlib.GetPoolConnector(pool) вызывает
// pool.Acquire в Connect() и pconn.Release() только в (*Conn).Close(),
// поэтому SetMaxIdleConns(0) немедленно возвращает соединение обратно в
// pgxpool, позволяя MinConns: 0, MaxConnIdleTime: 1m и HealthCheckPeriod: 5m
// работать корректно.
func Open(ctx context.Context, dsn string, cfg PoolConfig) (*DB, error) {
	cfg = cfg.withDefaults()

	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: parse dsn: %w", err)
	}
	applyPoolConfig(poolCfg, cfg)

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: create pool: %w", err)
	}

	conf, err := newMapperConfig()
	if err != nil {
		pool.Close() // соединений ещё нет, но освобождаем ресурсы пула
		return nil, fmt.Errorf("postgres: load mappers: %w", err)
	}
	driverName := registerInstanceDriver(stdlib.GetPoolConnector(pool))
	engine, err := juice.New(withDriverName(conf, driverName))
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: create engine: %w", err)
	}
	engine.DB().SetMaxOpenConns(int(cfg.MaxConns))
	engine.DB().SetMaxIdleConns(0)

	return &DB{pool: pool, engine: engine}, nil
}

// Close закрывает пул и все выданные им соединения.
func (db *DB) Close() error {
	if err := db.engine.Close(); err != nil {
		return fmt.Errorf("postgres: close engine: %w", err)
	}
	db.pool.Close()
	return nil
}

// Ping проверяет доступность БД.
func (db *DB) Ping(ctx context.Context) error {
	return db.pool.Ping(ctx)
}

// withTimeout — контекст с таймаутом на один запрос (docs/database.md).
func withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, queryTimeout)
}

// mapErr переводит ошибки драйвера в доменные sentinel-ошибки store;
// наружу тексты PostgreSQL не утекают: всё, что не распознано, —
// ErrInternal без деталей (код/констрейнт/сообщение PgError недоступны).
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			if pgErr.ConstraintName == "uq_users_email_normalized_active" {
				return store.ErrEmailExists
			}
			return store.ErrConflict
		case "23514":
			return store.ErrInvalidInput
		case "23503":
			return store.ErrConflict
		}
	}
	return fmt.Errorf("store: internal error: %w", store.ErrInternal)
}
