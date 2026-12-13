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
	"sync"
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

// Мьютекс здесь не нужен: адаптер под атомарным указателем, а регистрация
// драйверов сериализуется sync.Once.

// queryTimeout — таймаут одного запроса к БД (docs/database.md).
const queryTimeout = 5 * time.Second

// TTL одноразовых email-токенов.
const (
	emailTokenConfirmTTL = 24 * time.Hour
	emailTokenResetTTL   = time.Hour
)

// tokenEntropy — байтов энтропии в сырых токенах/sub/family_id.
const tokenEntropy = 32

// poolAdapter транслирует Open(name) database/sql в Connect() pgxpool:
// juice создаёт *sql.DB через sql.Open, соединения выделяются из pgxpool.
type poolAdapter struct {
	current atomic.Pointer[driver.Connector]
}

func (a *poolAdapter) set(c driver.Connector) { a.current.Store(&c) }

func (a *poolAdapter) Open(string) (driver.Conn, error) {
	c := a.current.Load()
	if c == nil {
		return nil, errors.New("postgres: pgxpool adapter is not initialized")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return (*c).Connect(ctx)
}

var (
	registerOnce sync.Once
	adapter      = &poolAdapter{}
)

// registerDrivers регистрирует адаптер в database/sql (однократно,
// sql.Register паникует при повторной регистрации) и одноимённый
// драйвер трансляции плейсхолдеров в juice/driver.
func registerDrivers(c driver.Connector) {
	registerOnce.Do(func() {
		sql.Register(poolDriverName, adapter)
		jdriver.Register(poolDriverName, &jdriver.PostgresDriver{})
	})
	adapter.set(c)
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
	_ store.UserStore       = (*DB)(nil)
	_ store.ClientStore     = (*DB)(nil)
	_ store.SessionStore    = (*DB)(nil)
	_ store.EphemeralStore  = (*DB)(nil)
	_ store.KeyStore        = (*DB)(nil)
	_ store.EmailTokenStore = (*DB)(nil)
	_ store.RefreshStore    = (*DB)(nil)
	_ store.TotpStore       = (*DB)(nil)
)

// Open поднимает pgxpool по DSN и создаёт juice-движок с XML-мапперами.
// Соединения выделяются из pgxpool; database/sql-пул сверху настраивается
// по плану: SetMaxOpenConns = MaxConns пула, MaxIdleConns низкий,
// ConnMaxIdleTime не задаём (idle-соединения закрывает pgxpool).
func Open(ctx context.Context, dsn string, cfg PoolConfig) (*DB, error) {
	cfg = cfg.withDefaults()

	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: parse dsn: %w", err)
	}
	poolCfg.MaxConns = cfg.MaxConns
	poolCfg.MinConns = cfg.MinConns
	poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	poolCfg.HealthCheckPeriod = cfg.HealthCheckPeriod

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: create pool: %w", err)
	}

	registerDrivers(stdlib.GetPoolConnector(pool))

	conf, err := newMapperConfig()
	if err != nil {
		pool.Close() // соединений ещё нет, но освобождаем ресурсы пула
		return nil, fmt.Errorf("postgres: load mappers: %w", err)
	}
	engine, err := juice.New(conf)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: create engine: %w", err)
	}
	engine.DB().SetMaxOpenConns(int(cfg.MaxConns))
	engine.DB().SetMaxIdleConns(1)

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
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		switch pgErr.ConstraintName {
		case "uq_users_email_normalized_active":
			return store.ErrEmailExists
		}
	}
	return fmt.Errorf("store: internal error: %w", store.ErrInternal)
}
