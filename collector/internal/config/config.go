package config

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	ModeLocal     = "local"
	ModeInCluster = "in-cluster"

	StorageModeFile     = "file"
	StorageModePostgres = "postgres"
	StorageModeBoth     = "both"

	DefaultClusterID              = "security-lab"
	DefaultKubeContext            = "kind-security-lab"
	DefaultLocalHubbleAddress     = "localhost:4245"
	DefaultInClusterHubbleAddress = "hubble-relay.kube-system.svc.cluster.local:80"
	DefaultStorageMode            = StorageModeFile
	DefaultOutputDir              = "data/runtime"
	DefaultMaxFileBytes           = 10 * 1024 * 1024 // 10 MiB per JSONL file before single-file rotation
	DefaultQueueSize              = 2048
	DefaultPostgresMaxConns       = 10
	DefaultPostgresBatchSize      = 128
	DefaultPostgresFlushInterval  = 250 * time.Millisecond
	DefaultProcessingInterval     = 2 * time.Second
	// Realistic defaults sized for the local 2 GiB PostgreSQL PVC (~50 flows/s -> ~440 MB/h raw, ~190 MB/h normalized).
	DefaultRetentionRaw             = 1 * time.Hour
	DefaultRetentionNormalized      = 2 * time.Hour
	DefaultRetentionEdges           = 7 * 24 * time.Hour
	DefaultRetentionHistory         = 7 * 24 * time.Hour
	DefaultRetentionAuditRaw        = 2 * time.Hour
	DefaultRetentionAuditNormalized = 6 * time.Hour
	DefaultRetentionAuditAggregated = 7 * 24 * time.Hour
	DefaultAuditPollInterval        = 500 * time.Millisecond
	DefaultRetentionInterval   = 5 * time.Minute
	DefaultStorageBudgetMB     = 2048
	DefaultStorageWarnPct      = 70
	DefaultStorageCriticalPct  = 85
	DefaultLogLevel            = "info"
	DefaultBackoffInitial      = 1 * time.Second
	DefaultBackoffMax          = 30 * time.Second
	DefaultDialTimeout         = 10 * time.Second
	DefaultK8sResyncPeriod     = 5 * time.Minute
)

// Config holds all runtime configuration for the collector service.
// It is intentionally workload-agnostic and never hardcodes application namespaces.
type Config struct {
	ClusterID     string `json:"cluster_id"`
	ExecutionMode string `json:"execution_mode"`

	Kubeconfig  string `json:"kubeconfig"`
	KubeContext string `json:"kube_context"`

	HubbleAddress       string        `json:"hubble_address"`
	HubbleInsecure      bool          `json:"hubble_insecure"`
	HubbleTLSServerName string        `json:"hubble_tls_server_name"`
	HubbleTLSCAFile     string        `json:"hubble_tls_ca_file"`
	HubbleTLSCertFile   string        `json:"hubble_tls_cert_file"`
	HubbleTLSKeyFile    string        `json:"hubble_tls_key_file"`
	HubbleBackoffInit   time.Duration `json:"hubble_backoff_initial"`
	HubbleBackoffMax    time.Duration `json:"hubble_backoff_max"`
	HubbleDialTimeout   time.Duration `json:"hubble_dial_timeout"`

	FilterNamespaces []string `json:"filter_namespaces"`
	FilterVerdicts   []string `json:"filter_verdicts"`
	FilterProtocols  []string `json:"filter_protocols"`
	FilterEventTypes []string `json:"filter_event_types"`

	K8sResyncPeriod          time.Duration `json:"k8s_resync_period"`
	IncludeConfigMapMetadata bool          `json:"include_configmap_metadata"`

	StorageMode              string        `json:"storage_mode"`
	DatabaseURL              string        `json:"database_url"`
	PostgresMaxConns         int           `json:"postgres_max_conns"`
	PostgresBatchSize        int           `json:"postgres_batch_size"`
	PostgresFlushInterval    time.Duration `json:"postgres_flush_interval"`
	EnableProcessing         bool          `json:"enable_processing"`
	ProcessingInterval       time.Duration `json:"processing_interval"`
	RetentionRaw             time.Duration `json:"retention_raw"`
	RetentionNormalized      time.Duration `json:"retention_normalized"`
	RetentionEdges           time.Duration `json:"retention_edges"`
	RetentionResourceHistory time.Duration `json:"retention_resource_history"`
	RetentionAuditRaw        time.Duration `json:"retention_audit_raw"`
	RetentionAuditNormalized time.Duration `json:"retention_audit_normalized"`
	RetentionAuditAggregated time.Duration `json:"retention_audit_aggregated"`
	RetentionInterval        time.Duration `json:"retention_interval"`
	StorageBudgetMB          int64         `json:"storage_budget_mb"`
	StorageWarnPct           int           `json:"storage_warn_pct"`
	StorageCriticalPct       int           `json:"storage_critical_pct"`

	EnableHubble        bool          `json:"enable_hubble"`
	EnableK8s           bool          `json:"enable_k8s"`
	EnableAudit         bool          `json:"enable_audit"`
	AuditLogPath        string        `json:"audit_log_path"`
	AuditCheckpointPath string        `json:"audit_checkpoint_path"`
	AuditPollInterval   time.Duration `json:"audit_poll_interval"`
	AuditExcludeUsers   []string      `json:"audit_exclude_users"`

	OutputDir          string        `json:"output_dir"`
	OutputMaxFileBytes int64         `json:"output_max_file_bytes"`
	OutputQueueSize    int           `json:"output_queue_size"`
	MaxDuration        time.Duration `json:"max_duration"`
	MaxFlowEvents      int64         `json:"max_flow_events"`

	LogLevel string `json:"log_level"`
}

// Defaults returns safe defaults for local development against kind-security-lab.
func Defaults() Config {
	home, _ := os.UserHomeDir()
	defaultKubeconfig := ""
	if home != "" {
		defaultKubeconfig = filepath.Join(home, ".kube", "config")
	}
	return Config{
		ClusterID:                DefaultClusterID,
		ExecutionMode:            ModeLocal,
		Kubeconfig:               defaultKubeconfig,
		KubeContext:              DefaultKubeContext,
		HubbleAddress:            DefaultLocalHubbleAddress,
		HubbleInsecure:           true,
		HubbleBackoffInit:        DefaultBackoffInitial,
		HubbleBackoffMax:         DefaultBackoffMax,
		HubbleDialTimeout:        DefaultDialTimeout,
		K8sResyncPeriod:          DefaultK8sResyncPeriod,
		IncludeConfigMapMetadata: false,
		StorageMode:              DefaultStorageMode,
		PostgresMaxConns:         DefaultPostgresMaxConns,
		PostgresBatchSize:        DefaultPostgresBatchSize,
		PostgresFlushInterval:    DefaultPostgresFlushInterval,
		EnableProcessing:         true,
		ProcessingInterval:       DefaultProcessingInterval,
		RetentionRaw:             DefaultRetentionRaw,
		RetentionNormalized:      DefaultRetentionNormalized,
		RetentionEdges:           DefaultRetentionEdges,
		RetentionResourceHistory: DefaultRetentionHistory,
		RetentionAuditRaw:        DefaultRetentionAuditRaw,
		RetentionAuditNormalized: DefaultRetentionAuditNormalized,
		RetentionAuditAggregated: DefaultRetentionAuditAggregated,
		RetentionInterval:        DefaultRetentionInterval,
		StorageBudgetMB:          DefaultStorageBudgetMB,
		StorageWarnPct:           DefaultStorageWarnPct,
		StorageCriticalPct:       DefaultStorageCriticalPct,
		EnableHubble:             true,
		EnableK8s:                true,
		EnableAudit:              false,
		AuditPollInterval:        DefaultAuditPollInterval,
		OutputDir:                DefaultOutputDir,
		OutputMaxFileBytes:       DefaultMaxFileBytes,
		OutputQueueSize:          DefaultQueueSize,
		LogLevel:                 DefaultLogLevel,
	}
}

// Load parses configuration with precedence: CLI flags > environment variables > optional JSON config file > defaults.
func Load(args []string) (Config, error) {
	cfg := Defaults()

	// Check for optional config file via env or pre-scan of --config flag.
	configFile := strings.TrimSpace(os.Getenv("CONFIG_FILE"))
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" || args[i] == "-config" {
			if i+1 < len(args) {
				configFile = args[i+1]
			}
		} else if strings.HasPrefix(args[i], "--config=") {
			configFile = strings.TrimPrefix(args[i], "--config=")
		} else if strings.HasPrefix(args[i], "-config=") {
			configFile = strings.TrimPrefix(args[i], "-config=")
		}
	}
	if configFile != "" {
		if err := applyJSONFile(&cfg, configFile); err != nil {
			return Config{}, fmt.Errorf("load config file %q: %w", configFile, err)
		}
	}

	// Apply environment variables.
	if err := applyEnv(&cfg); err != nil {
		return Config{}, err
	}

	// Adjust mode-sensitive defaults when switching to in-cluster without explicit overrides.
	if cfg.ExecutionMode == ModeInCluster {
		if os.Getenv("HUBBLE_ADDRESS") == "" && cfg.HubbleAddress == DefaultLocalHubbleAddress {
			cfg.HubbleAddress = DefaultInClusterHubbleAddress
		}
		if os.Getenv("KUBE_CONTEXT") == "" && cfg.KubeContext == DefaultKubeContext {
			cfg.KubeContext = ""
		}
	}

	// Parse CLI flags overriding env and config file.
	fs := flag.NewFlagSet("collector", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var configFlag string
	var namespacesCSV, verdictsCSV, protocolsCSV, eventTypesCSV string
	namespacesCSV = strings.Join(cfg.FilterNamespaces, ",")
	verdictsCSV = strings.Join(cfg.FilterVerdicts, ",")
	protocolsCSV = strings.Join(cfg.FilterProtocols, ",")
	eventTypesCSV = strings.Join(cfg.FilterEventTypes, ",")

	fs.StringVar(&configFlag, "config", configFile, "Optional path to JSON configuration file")
	fs.StringVar(&cfg.ClusterID, "cluster-id", cfg.ClusterID, "Logical cluster identifier attached to collected events")
	fs.StringVar(&cfg.ExecutionMode, "mode", cfg.ExecutionMode, "Execution mode: local or in-cluster")
	fs.StringVar(&cfg.Kubeconfig, "kubeconfig", cfg.Kubeconfig, "Path to kubeconfig file (local mode)")
	fs.StringVar(&cfg.KubeContext, "kube-context", cfg.KubeContext, "Explicit kubeconfig context name (required in local mode)")
	fs.StringVar(&cfg.HubbleAddress, "hubble-address", cfg.HubbleAddress, "Hubble Relay gRPC endpoint address (host:port)")
	fs.BoolVar(&cfg.HubbleInsecure, "hubble-insecure", cfg.HubbleInsecure, "Use plaintext gRPC connection to Hubble Relay (local dev only)")
	fs.StringVar(&cfg.HubbleTLSServerName, "hubble-tls-server-name", cfg.HubbleTLSServerName, "Expected TLS server name for Hubble Relay")
	fs.StringVar(&cfg.HubbleTLSCAFile, "hubble-tls-ca-file", cfg.HubbleTLSCAFile, "Path to CA certificate for Hubble Relay TLS")
	fs.StringVar(&cfg.HubbleTLSCertFile, "hubble-tls-cert-file", cfg.HubbleTLSCertFile, "Path to client certificate for Hubble Relay mTLS")
	fs.StringVar(&cfg.HubbleTLSKeyFile, "hubble-tls-key-file", cfg.HubbleTLSKeyFile, "Path to client key for Hubble Relay mTLS")
	fs.DurationVar(&cfg.HubbleBackoffInit, "hubble-backoff-initial", cfg.HubbleBackoffInit, "Initial reconnect backoff for Hubble Relay")
	fs.DurationVar(&cfg.HubbleBackoffMax, "hubble-backoff-max", cfg.HubbleBackoffMax, "Maximum reconnect backoff for Hubble Relay")
	fs.DurationVar(&cfg.HubbleDialTimeout, "hubble-dial-timeout", cfg.HubbleDialTimeout, "Connection timeout for Hubble Relay")
	fs.StringVar(&namespacesCSV, "namespaces", namespacesCSV, "Optional comma-separated namespace filter (empty collects all namespaces)")
	fs.StringVar(&verdictsCSV, "verdicts", verdictsCSV, "Optional comma-separated Hubble verdict filter (e.g. FORWARDED,DROPPED)")
	fs.StringVar(&protocolsCSV, "protocols", protocolsCSV, "Optional comma-separated protocol filter (e.g. TCP,UDP)")
	fs.StringVar(&eventTypesCSV, "event-types", eventTypesCSV, "Optional comma-separated Hubble event type filter")
	fs.DurationVar(&cfg.K8sResyncPeriod, "k8s-resync-period", cfg.K8sResyncPeriod, "Informer resync period")
	fs.BoolVar(&cfg.IncludeConfigMapMetadata, "include-configmap-metadata", cfg.IncludeConfigMapMetadata, "Include ConfigMap metadata without ConfigMap data contents")
	fs.StringVar(&cfg.StorageMode, "storage-mode", cfg.StorageMode, "Storage mode: file, postgres, or both")
	fs.StringVar(&cfg.DatabaseURL, "database-url", cfg.DatabaseURL, "PostgreSQL connection DSN (required when storage-mode is postgres or both)")
	fs.IntVar(&cfg.PostgresMaxConns, "pg-max-conns", cfg.PostgresMaxConns, "Maximum PostgreSQL connection pool size")
	fs.IntVar(&cfg.PostgresBatchSize, "pg-batch-size", cfg.PostgresBatchSize, "Network event insert batch size for PostgreSQL")
	fs.DurationVar(&cfg.PostgresFlushInterval, "pg-flush-interval", cfg.PostgresFlushInterval, "Batch flush interval for PostgreSQL network inserts")
	fs.BoolVar(&cfg.EnableProcessing, "enable-processing", cfg.EnableProcessing, "Run Phase 3 normalization, identity resolution, aggregation, and retention when PostgreSQL is enabled")
	fs.DurationVar(&cfg.ProcessingInterval, "processing-interval", cfg.ProcessingInterval, "Interval between incremental normalization/aggregation passes")
	fs.DurationVar(&cfg.RetentionRaw, "retention-raw", cfg.RetentionRaw, "Retention duration for processed raw network_events")
	fs.DurationVar(&cfg.RetentionNormalized, "retention-normalized", cfg.RetentionNormalized, "Retention duration for aggregated normalized_flows")
	fs.DurationVar(&cfg.RetentionEdges, "retention-edges", cfg.RetentionEdges, "Retention duration for communication_edges")
	fs.DurationVar(&cfg.RetentionResourceHistory, "retention-resource-history", cfg.RetentionResourceHistory, "Retention duration for resource_history")
	fs.DurationVar(&cfg.RetentionAuditRaw, "retention-audit-raw", cfg.RetentionAuditRaw, "Retention duration for processed raw audit_events")
	fs.DurationVar(&cfg.RetentionAuditNormalized, "retention-audit-normalized", cfg.RetentionAuditNormalized, "Retention duration for aggregated normalized_audit_events")
	fs.DurationVar(&cfg.RetentionAuditAggregated, "retention-audit-aggregated", cfg.RetentionAuditAggregated, "Retention duration for aggregated_audit_permissions")
	fs.DurationVar(&cfg.RetentionInterval, "retention-interval", cfg.RetentionInterval, "Interval between bounded retention cleanup passes")
	fs.BoolVar(&cfg.EnableHubble, "enable-hubble", cfg.EnableHubble, "Enable Hubble Relay network flow collection")
	fs.BoolVar(&cfg.EnableK8s, "enable-k8s", cfg.EnableK8s, "Enable Kubernetes configuration & RBAC inventory retrieval")
	fs.BoolVar(&cfg.EnableAudit, "enable-audit", cfg.EnableAudit, "Enable Kubernetes JSON audit log file tailing")
	fs.StringVar(&cfg.AuditLogPath, "audit-log-path", cfg.AuditLogPath, "Path to Kubernetes JSON audit log file")
	fs.StringVar(&cfg.AuditCheckpointPath, "audit-checkpoint-path", cfg.AuditCheckpointPath, "Optional local JSON checkpoint file path for audit tailer")
	fs.DurationVar(&cfg.AuditPollInterval, "audit-poll-interval", cfg.AuditPollInterval, "Polling interval for audit log tailer")
	fs.Int64Var(&cfg.StorageBudgetMB, "storage-budget-mb", cfg.StorageBudgetMB, "Configured PostgreSQL volume budget in MiB for capacity warnings")
	fs.IntVar(&cfg.StorageWarnPct, "storage-warn-pct", cfg.StorageWarnPct, "PostgreSQL storage warning threshold percentage")
	fs.IntVar(&cfg.StorageCriticalPct, "storage-critical-pct", cfg.StorageCriticalPct, "PostgreSQL storage critical threshold percentage")
	fs.StringVar(&cfg.OutputDir, "output-dir", cfg.OutputDir, "Directory for local JSONL and snapshot output")
	fs.Int64Var(&cfg.OutputMaxFileBytes, "max-file-bytes", cfg.OutputMaxFileBytes, "Maximum bytes per JSONL file before single-file rotation")
	fs.IntVar(&cfg.OutputQueueSize, "queue-size", cfg.OutputQueueSize, "Bounded output queue capacity")
	fs.DurationVar(&cfg.MaxDuration, "duration", cfg.MaxDuration, "Optional maximum collection duration for bounded runs (0 = continuous)")
	fs.Int64Var(&cfg.MaxFlowEvents, "max-flows", cfg.MaxFlowEvents, "Optional maximum flow events to collect before exiting (0 = unlimited)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level: debug, info, warn, error")

	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("parse flags: %w", err)
	}

	// Re-apply in-cluster hubble default if --mode=in-cluster was passed without --hubble-address.
	modeFlagSet := false
	hubbleAddrFlagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "mode" {
			modeFlagSet = true
		}
		if f.Name == "hubble-address" {
			hubbleAddrFlagSet = true
		}
	})
	if modeFlagSet && cfg.ExecutionMode == ModeInCluster && !hubbleAddrFlagSet && os.Getenv("HUBBLE_ADDRESS") == "" && cfg.HubbleAddress == DefaultLocalHubbleAddress {
		cfg.HubbleAddress = DefaultInClusterHubbleAddress
	}

	cfg.FilterNamespaces = splitCSV(namespacesCSV)
	cfg.FilterVerdicts = splitCSV(verdictsCSV)
	cfg.FilterProtocols = splitCSV(protocolsCSV)
	cfg.FilterEventTypes = splitCSV(eventTypesCSV)

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks configuration invariants and prevents accidental cluster mis-targeting.
func (c Config) Validate() error {
	if strings.TrimSpace(c.ClusterID) == "" {
		return errors.New("cluster_id must not be empty")
	}
	switch c.ExecutionMode {
	case ModeLocal:
		if strings.TrimSpace(c.KubeContext) == "" {
			return errors.New("kube_context must be explicitly set in local mode to avoid targeting an unrelated cluster")
		}
	case ModeInCluster:
		// Uses in-cluster ServiceAccount config; kube_context is not required.
	default:
		return fmt.Errorf("invalid execution_mode %q: must be %q or %q", c.ExecutionMode, ModeLocal, ModeInCluster)
	}
	if c.EnableHubble && strings.TrimSpace(c.HubbleAddress) == "" {
		return errors.New("hubble_address must not be empty when enable_hubble is true")
	}
	if c.EnableAudit && strings.TrimSpace(c.AuditLogPath) == "" {
		return errors.New("audit_log_path must be set when enable_audit is true")
	}
	if (c.HubbleTLSCertFile != "") != (c.HubbleTLSKeyFile != "") {
		return errors.New("hubble_tls_cert_file and hubble_tls_key_file must both be set together")
	}
	if c.HubbleBackoffInit <= 0 || c.HubbleBackoffMax <= 0 || c.HubbleBackoffInit > c.HubbleBackoffMax {
		return errors.New("hubble backoff durations must be positive and initial <= max")
	}
	if c.HubbleDialTimeout <= 0 {
		return errors.New("hubble_dial_timeout must be positive")
	}
	switch strings.ToLower(strings.TrimSpace(c.StorageMode)) {
	case StorageModeFile:
		if strings.TrimSpace(c.OutputDir) == "" {
			return errors.New("output_dir must not be empty when storage_mode is file")
		}
	case StorageModePostgres:
		if strings.TrimSpace(c.DatabaseURL) == "" {
			return errors.New("database_url must be set when storage_mode is postgres")
		}
	case StorageModeBoth:
		if strings.TrimSpace(c.OutputDir) == "" {
			return errors.New("output_dir must not be empty when storage_mode is both")
		}
		if strings.TrimSpace(c.DatabaseURL) == "" {
			return errors.New("database_url must be set when storage_mode is both")
		}
	default:
		return fmt.Errorf("invalid storage_mode %q: must be %q, %q, or %q", c.StorageMode, StorageModeFile, StorageModePostgres, StorageModeBoth)
	}
	if c.OutputMaxFileBytes <= 0 {
		return errors.New("output_max_file_bytes must be positive")
	}
	if c.OutputQueueSize <= 0 {
		return errors.New("output_queue_size must be positive")
	}
	if c.MaxDuration < 0 {
		return errors.New("max_duration must not be negative")
	}
	if c.MaxFlowEvents < 0 {
		return errors.New("max_flow_events must not be negative")
	}
	if _, err := ParseLogLevel(c.LogLevel); err != nil {
		return err
	}
	return nil
}

// ParseLogLevel converts string log level into slog.Level.
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log_level %q: expected debug, info, warn, or error", raw)
	}
}

type fileConfig struct {
	ClusterID                *string  `json:"cluster_id"`
	ExecutionMode            *string  `json:"execution_mode"`
	Kubeconfig               *string  `json:"kubeconfig"`
	KubeContext              *string  `json:"kube_context"`
	HubbleAddress            *string  `json:"hubble_address"`
	HubbleInsecure           *bool    `json:"hubble_insecure"`
	HubbleTLSServerName      *string  `json:"hubble_tls_server_name"`
	HubbleTLSCAFile          *string  `json:"hubble_tls_ca_file"`
	HubbleTLSCertFile        *string  `json:"hubble_tls_cert_file"`
	HubbleTLSKeyFile         *string  `json:"hubble_tls_key_file"`
	HubbleBackoffInit        *string  `json:"hubble_backoff_initial"`
	HubbleBackoffMax         *string  `json:"hubble_backoff_max"`
	HubbleDialTimeout        *string  `json:"hubble_dial_timeout"`
	FilterNamespaces         []string `json:"filter_namespaces"`
	FilterVerdicts           []string `json:"filter_verdicts"`
	FilterProtocols          []string `json:"filter_protocols"`
	FilterEventTypes         []string `json:"filter_event_types"`
	K8sResyncPeriod          *string  `json:"k8s_resync_period"`
	IncludeConfigMapMetadata *bool    `json:"include_configmap_metadata"`
	OutputDir                *string  `json:"output_dir"`
	OutputMaxFileBytes       *int64   `json:"output_max_file_bytes"`
	OutputQueueSize          *int     `json:"output_queue_size"`
	MaxDuration              *string  `json:"max_duration"`
	MaxFlowEvents            *int64   `json:"max_flow_events"`
	LogLevel                 *string  `json:"log_level"`
}

func applyJSONFile(cfg *Config, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fc fileConfig
	if err := json.Unmarshal(raw, &fc); err != nil {
		return err
	}
	if fc.ClusterID != nil {
		cfg.ClusterID = *fc.ClusterID
	}
	if fc.ExecutionMode != nil {
		cfg.ExecutionMode = *fc.ExecutionMode
	}
	if fc.Kubeconfig != nil {
		cfg.Kubeconfig = *fc.Kubeconfig
	}
	if fc.KubeContext != nil {
		cfg.KubeContext = *fc.KubeContext
	}
	if fc.HubbleAddress != nil {
		cfg.HubbleAddress = *fc.HubbleAddress
	}
	if fc.HubbleInsecure != nil {
		cfg.HubbleInsecure = *fc.HubbleInsecure
	}
	if fc.HubbleTLSServerName != nil {
		cfg.HubbleTLSServerName = *fc.HubbleTLSServerName
	}
	if fc.HubbleTLSCAFile != nil {
		cfg.HubbleTLSCAFile = *fc.HubbleTLSCAFile
	}
	if fc.HubbleTLSCertFile != nil {
		cfg.HubbleTLSCertFile = *fc.HubbleTLSCertFile
	}
	if fc.HubbleTLSKeyFile != nil {
		cfg.HubbleTLSKeyFile = *fc.HubbleTLSKeyFile
	}
	if fc.HubbleBackoffInit != nil {
		d, err := time.ParseDuration(*fc.HubbleBackoffInit)
		if err != nil {
			return fmt.Errorf("invalid hubble_backoff_initial: %w", err)
		}
		cfg.HubbleBackoffInit = d
	}
	if fc.HubbleBackoffMax != nil {
		d, err := time.ParseDuration(*fc.HubbleBackoffMax)
		if err != nil {
			return fmt.Errorf("invalid hubble_backoff_max: %w", err)
		}
		cfg.HubbleBackoffMax = d
	}
	if fc.HubbleDialTimeout != nil {
		d, err := time.ParseDuration(*fc.HubbleDialTimeout)
		if err != nil {
			return fmt.Errorf("invalid hubble_dial_timeout: %w", err)
		}
		cfg.HubbleDialTimeout = d
	}
	if fc.FilterNamespaces != nil {
		cfg.FilterNamespaces = fc.FilterNamespaces
	}
	if fc.FilterVerdicts != nil {
		cfg.FilterVerdicts = fc.FilterVerdicts
	}
	if fc.FilterProtocols != nil {
		cfg.FilterProtocols = fc.FilterProtocols
	}
	if fc.FilterEventTypes != nil {
		cfg.FilterEventTypes = fc.FilterEventTypes
	}
	if fc.K8sResyncPeriod != nil {
		d, err := time.ParseDuration(*fc.K8sResyncPeriod)
		if err != nil {
			return fmt.Errorf("invalid k8s_resync_period: %w", err)
		}
		cfg.K8sResyncPeriod = d
	}
	if fc.IncludeConfigMapMetadata != nil {
		cfg.IncludeConfigMapMetadata = *fc.IncludeConfigMapMetadata
	}
	if fc.OutputDir != nil {
		cfg.OutputDir = *fc.OutputDir
	}
	if fc.OutputMaxFileBytes != nil {
		cfg.OutputMaxFileBytes = *fc.OutputMaxFileBytes
	}
	if fc.OutputQueueSize != nil {
		cfg.OutputQueueSize = *fc.OutputQueueSize
	}
	if fc.MaxDuration != nil {
		d, err := time.ParseDuration(*fc.MaxDuration)
		if err != nil {
			return fmt.Errorf("invalid max_duration: %w", err)
		}
		cfg.MaxDuration = d
	}
	if fc.MaxFlowEvents != nil {
		cfg.MaxFlowEvents = *fc.MaxFlowEvents
	}
	if fc.LogLevel != nil {
		cfg.LogLevel = *fc.LogLevel
	}
	return nil
}

func applyEnv(cfg *Config) error {
	setStr := func(env string, target *string) {
		if v, ok := os.LookupEnv(env); ok && strings.TrimSpace(v) != "" {
			*target = strings.TrimSpace(v)
		}
	}
	setBool := func(env string, target *bool) error {
		if v, ok := os.LookupEnv(env); ok && strings.TrimSpace(v) != "" {
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", env, v, err)
			}
			*target = b
		}
		return nil
	}
	setDuration := func(env string, target *time.Duration) error {
		if v, ok := os.LookupEnv(env); ok && strings.TrimSpace(v) != "" {
			d, err := time.ParseDuration(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", env, v, err)
			}
			*target = d
		}
		return nil
	}
	setInt64 := func(env string, target *int64) error {
		if v, ok := os.LookupEnv(env); ok && strings.TrimSpace(v) != "" {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", env, v, err)
			}
			*target = n
		}
		return nil
	}
	setInt := func(env string, target *int) error {
		if v, ok := os.LookupEnv(env); ok && strings.TrimSpace(v) != "" {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("invalid %s=%q: %w", env, v, err)
			}
			*target = n
		}
		return nil
	}

	setStr("CLUSTER_ID", &cfg.ClusterID)
	setStr("EXECUTION_MODE", &cfg.ExecutionMode)
	setStr("KUBECONFIG", &cfg.Kubeconfig)
	setStr("KUBE_CONTEXT", &cfg.KubeContext)
	setStr("HUBBLE_ADDRESS", &cfg.HubbleAddress)
	setStr("HUBBLE_TLS_SERVER_NAME", &cfg.HubbleTLSServerName)
	setStr("HUBBLE_TLS_CA_FILE", &cfg.HubbleTLSCAFile)
	setStr("HUBBLE_TLS_CERT_FILE", &cfg.HubbleTLSCertFile)
	setStr("HUBBLE_TLS_KEY_FILE", &cfg.HubbleTLSKeyFile)
	setStr("OUTPUT_DIR", &cfg.OutputDir)
	setStr("STORAGE_MODE", &cfg.StorageMode)
	setStr("DATABASE_URL", &cfg.DatabaseURL)
	setStr("LOG_LEVEL", &cfg.LogLevel)

	if err := setBool("HUBBLE_INSECURE", &cfg.HubbleInsecure); err != nil {
		return err
	}
	if err := setBool("INCLUDE_CONFIGMAP_METADATA", &cfg.IncludeConfigMapMetadata); err != nil {
		return err
	}
	if err := setBool("ENABLE_PROCESSING", &cfg.EnableProcessing); err != nil {
		return err
	}
	if err := setBool("ENABLE_HUBBLE", &cfg.EnableHubble); err != nil {
		return err
	}
	if err := setBool("ENABLE_K8S", &cfg.EnableK8s); err != nil {
		return err
	}
	if err := setBool("ENABLE_AUDIT", &cfg.EnableAudit); err != nil {
		return err
	}
	setStr("AUDIT_LOG_PATH", &cfg.AuditLogPath)
	setStr("AUDIT_CHECKPOINT_PATH", &cfg.AuditCheckpointPath)
	if err := setDuration("AUDIT_POLL_INTERVAL", &cfg.AuditPollInterval); err != nil {
		return err
	}
	if err := setDuration("RETENTION_AUDIT_RAW", &cfg.RetentionAuditRaw); err != nil {
		return err
	}
	if err := setDuration("RETENTION_AUDIT_NORMALIZED", &cfg.RetentionAuditNormalized); err != nil {
		return err
	}
	if err := setDuration("RETENTION_AUDIT_AGGREGATED", &cfg.RetentionAuditAggregated); err != nil {
		return err
	}
	if v, ok := os.LookupEnv("AUDIT_EXCLUDE_USERS"); ok {
		cfg.AuditExcludeUsers = splitCSV(v)
	}
	if err := setInt("PG_MAX_CONNS", &cfg.PostgresMaxConns); err != nil {
		return err
	}
	if err := setInt("PG_BATCH_SIZE", &cfg.PostgresBatchSize); err != nil {
		return err
	}
	if err := setDuration("PG_FLUSH_INTERVAL", &cfg.PostgresFlushInterval); err != nil {
		return err
	}
	if err := setDuration("PROCESSING_INTERVAL", &cfg.ProcessingInterval); err != nil {
		return err
	}
	if err := setDuration("RETENTION_RAW", &cfg.RetentionRaw); err != nil {
		return err
	}
	if err := setDuration("RETENTION_NORMALIZED", &cfg.RetentionNormalized); err != nil {
		return err
	}
	if err := setDuration("RETENTION_EDGES", &cfg.RetentionEdges); err != nil {
		return err
	}
	if err := setDuration("RETENTION_RESOURCE_HISTORY", &cfg.RetentionResourceHistory); err != nil {
		return err
	}
	if err := setDuration("RETENTION_INTERVAL", &cfg.RetentionInterval); err != nil {
		return err
	}
	if err := setInt64("DB_STORAGE_BUDGET_MB", &cfg.StorageBudgetMB); err != nil {
		return err
	}
	if err := setInt("DB_STORAGE_WARN_PCT", &cfg.StorageWarnPct); err != nil {
		return err
	}
	if err := setInt("DB_STORAGE_CRITICAL_PCT", &cfg.StorageCriticalPct); err != nil {
		return err
	}
	if err := setDuration("HUBBLE_BACKOFF_INITIAL", &cfg.HubbleBackoffInit); err != nil {
		return err
	}
	if err := setDuration("HUBBLE_BACKOFF_MAX", &cfg.HubbleBackoffMax); err != nil {
		return err
	}
	if err := setDuration("HUBBLE_DIAL_TIMEOUT", &cfg.HubbleDialTimeout); err != nil {
		return err
	}
	if err := setDuration("K8S_RESYNC_PERIOD", &cfg.K8sResyncPeriod); err != nil {
		return err
	}
	if err := setDuration("MAX_DURATION", &cfg.MaxDuration); err != nil {
		return err
	}
	if err := setInt64("OUTPUT_MAX_FILE_BYTES", &cfg.OutputMaxFileBytes); err != nil {
		return err
	}
	if err := setInt("OUTPUT_QUEUE_SIZE", &cfg.OutputQueueSize); err != nil {
		return err
	}
	if err := setInt64("MAX_FLOW_EVENTS", &cfg.MaxFlowEvents); err != nil {
		return err
	}

	if v, ok := os.LookupEnv("FILTER_NAMESPACES"); ok {
		cfg.FilterNamespaces = splitCSV(v)
	}
	if v, ok := os.LookupEnv("FILTER_VERDICTS"); ok {
		cfg.FilterVerdicts = splitCSV(v)
	}
	if v, ok := os.LookupEnv("FILTER_PROTOCOLS"); ok {
		cfg.FilterProtocols = splitCSV(v)
	}
	if v, ok := os.LookupEnv("FILTER_EVENT_TYPES"); ok {
		cfg.FilterEventTypes = splitCSV(v)
	}
	return nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
