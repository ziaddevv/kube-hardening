package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// StoreOptions configures the PostgreSQL connection pool.
type StoreOptions struct {
	DSN               string
	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	ConnectTimeout    time.Duration
	Logger            *slog.Logger
}

// Store owns the pgxpool connection pool and provides shared database helpers.
type Store struct {
	pool   *pgxpool.Pool
	logger *slog.Logger
}

// Open validates the DSN, initializes a bounded pgxpool, and verifies connectivity.
func Open(ctx context.Context, opts StoreOptions) (*Store, error) {
	if opts.DSN == "" {
		return nil, errors.New("postgres DSN must not be empty")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	poolCfg, err := pgxpool.ParseConfig(opts.DSN)
	if err != nil {
		return nil, fmt.Errorf("parse postgres DSN: %w", err)
	}

	if opts.MaxConns > 0 {
		poolCfg.MaxConns = opts.MaxConns
	} else {
		poolCfg.MaxConns = 10
	}
	if opts.MinConns >= 0 {
		poolCfg.MinConns = opts.MinConns
	}
	if opts.MaxConnLifetime > 0 {
		poolCfg.MaxConnLifetime = opts.MaxConnLifetime
	} else {
		poolCfg.MaxConnLifetime = 30 * time.Minute
	}
	if opts.MaxConnIdleTime > 0 {
		poolCfg.MaxConnIdleTime = opts.MaxConnIdleTime
	} else {
		poolCfg.MaxConnIdleTime = 5 * time.Minute
	}
	if opts.HealthCheckPeriod > 0 {
		poolCfg.HealthCheckPeriod = opts.HealthCheckPeriod
	} else {
		poolCfg.HealthCheckPeriod = 30 * time.Second
	}

	connectTimeout := opts.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	pool, err := pgxpool.NewWithConfig(pingCtx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create postgres pool: %w", err)
	}
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	return &Store{
		pool:   pool,
		logger: opts.Logger,
	}, nil
}

// Pool exposes the underlying pgxpool for internal storage/query packages.
func (s *Store) Pool() *pgxpool.Pool {
	return s.pool
}

// Ping verifies database availability.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Close shuts down the connection pool cleanly.
func (s *Store) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

// HealthRecord describes an operational or telemetry health event persisted in collection_health.
type HealthRecord struct {
	ClusterID  string
	Component  string
	EventType  string
	Severity   string
	Count      int64
	Message    string
	Details    map[string]any
	RecordedAt time.Time
}

// RecordHealth inserts a parameterized observability record into collection_health.
func (s *Store) RecordHealth(ctx context.Context, rec HealthRecord) error {
	if rec.Count <= 0 {
		rec.Count = 1
	}
	if rec.Severity == "" {
		rec.Severity = "info"
	}
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = time.Now().UTC()
	}
	detailsJSON := []byte("{}")
	if len(rec.Details) > 0 {
		if b, err := json.Marshal(rec.Details); err == nil {
			detailsJSON = b
		}
	}

	_, err := s.pool.Exec(ctx, `
		INSERT INTO collection_health (cluster_id, component, event_type, severity, count, message, details, recorded_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
	`, rec.ClusterID, rec.Component, rec.EventType, rec.Severity, rec.Count, rec.Message, string(detailsJSON), rec.RecordedAt)
	return err
}
