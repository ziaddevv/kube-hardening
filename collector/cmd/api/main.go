package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kube-hardening/collector/internal/api"
	"github.com/kube-hardening/collector/internal/config"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "api error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("api", flag.ContinueOnError)
	listenAddr := fs.String("listen-addr", envStr("API_LISTEN_ADDR", ":8081"), "HTTP listen address")
	databaseURL := fs.String("database-url", envStr("DATABASE_URL", ""), "Read-only PostgreSQL connection DSN")
	defaultCluster := fs.String("cluster-id", envStr("CLUSTER_ID", "security-lab"), "Default cluster ID when omitted from query")
	corsOrigins := fs.String("cors-origins", envStr("API_CORS_ORIGINS", "http://localhost:3000,http://localhost:5173,http://127.0.0.1:3000,http://127.0.0.1:5173"), "Comma-separated allowed CORS origins")
	pgMaxConns := fs.Int("pg-max-conns", envInt("PG_MAX_CONNS", 10), "PostgreSQL pool max connections")
	budgetMB := fs.Int64("storage-budget-mb", envInt64("DB_STORAGE_BUDGET_MB", 2048), "PostgreSQL volume budget in MiB for status reporting")
	warnPct := fs.Int("storage-warn-pct", envInt("DB_STORAGE_WARN_PCT", 70), "Storage warning threshold percentage")
	critPct := fs.Int("storage-critical-pct", envInt("DB_STORAGE_CRITICAL_PCT", 85), "Storage critical threshold percentage")
	logLevel := fs.String("log-level", envStr("LOG_LEVEL", "info"), "Log level: debug, info, warn, error")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*databaseURL) == "" {
		return errors.New("DATABASE_URL or --database-url is required (use read-only role kube_hardening_ro)")
	}

	lvl, err := config.ParseLogLevel(*logLevel)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := postgres.Open(ctx, postgres.StoreOptions{
		DSN:      *databaseURL,
		MaxConns: int32(*pgMaxConns),
		Logger:   logger.With("component", "postgres-ro"),
	})
	if err != nil {
		return fmt.Errorf("connect to read-only postgres: %w", err)
	}
	defer store.Close()

	// Never log DATABASE_URL (contains credentials).
	origins := splitCSV(*corsOrigins)
	logger.Info("starting kube-hardening read-only REST API",
		"listen_addr", *listenAddr,
		"default_cluster_id", *defaultCluster,
		"cors_origins", origins,
		"storage_budget_mb", *budgetMB,
	)

	router := api.NewRouter(store, api.RouterOptions{
		DefaultClusterID:   *defaultCluster,
		AllowedCORSOrigins: origins,
		StorageBudgetMB:    *budgetMB,
		StorageWarnPct:     *warnPct,
		StorageCriticalPct: *critPct,
		Logger:             logger.With("component", "http"),
	})

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down API server gracefully...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	case serveErr := <-errCh:
		return serveErr
	}
}

func envStr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func envInt(k string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envInt64(k string, fallback int64) int64 {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return fallback
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
