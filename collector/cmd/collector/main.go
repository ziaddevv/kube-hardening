package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/kube-hardening/collector/internal/audit"
	"github.com/kube-hardening/collector/internal/config"
	"github.com/kube-hardening/collector/internal/hubble"
	"github.com/kube-hardening/collector/internal/inventory"
	"github.com/kube-hardening/collector/internal/kubernetes"
	"github.com/kube-hardening/collector/internal/output"
	"github.com/kube-hardening/collector/internal/processor"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "collector error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := config.Load(args)
	if err != nil {
		return err
	}

	level, err := config.ParseLogLevel(cfg.LogLevel)
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	storageMode := strings.ToLower(strings.TrimSpace(cfg.StorageMode))
	// Never log DatabaseURL because it contains credentials.
	logger.Info("starting kube-hardening collector",
		"cluster_id", cfg.ClusterID,
		"execution_mode", cfg.ExecutionMode,
		"kube_context", cfg.KubeContext,
		"hubble_address", cfg.HubbleAddress,
		"hubble_insecure", cfg.HubbleInsecure,
		"storage_mode", storageMode,
		"enable_processing", cfg.EnableProcessing && (storageMode == config.StorageModePostgres || storageMode == config.StorageModeBoth),
		"output_dir", cfg.OutputDir,
		"filter_namespaces", cfg.FilterNamespaces,
		"max_duration", cfg.MaxDuration.String(),
		"max_flow_events", cfg.MaxFlowEvents,
	)

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	if cfg.MaxDuration > 0 {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, cfg.MaxDuration)
		defer cancelTimeout()
	}

	// Build configured output sinks (file, postgres, or both).
	var (
		activeSinks []output.Sink
		pgStore     *postgres.Store
		pgSink      *postgres.Sink
		procEngine  *processor.Engine
	)

	if storageMode == config.StorageModeFile || storageMode == config.StorageModeBoth {
		fileSink, fsErr := output.NewFileSink(output.FileSinkOptions{
			Dir:          cfg.OutputDir,
			MaxFileBytes: cfg.OutputMaxFileBytes,
			QueueSize:    cfg.OutputQueueSize,
			Logger:       logger.With("component", "file-sink"),
		})
		if fsErr != nil {
			return fmt.Errorf("initialize file sink: %w", fsErr)
		}
		activeSinks = append(activeSinks, fileSink)
	}

	if storageMode == config.StorageModePostgres || storageMode == config.StorageModeBoth {
		var openErr error
		pgStore, openErr = postgres.Open(ctx, postgres.StoreOptions{
			DSN:      cfg.DatabaseURL,
			MaxConns: int32(cfg.PostgresMaxConns),
			Logger:   logger.With("component", "postgres-store"),
		})
		if openErr != nil {
			closeSinks(activeSinks)
			return fmt.Errorf("connect to postgres: %w", openErr)
		}
		defer pgStore.Close()

		if migErr := pgStore.Migrate(ctx); migErr != nil {
			closeSinks(activeSinks)
			return fmt.Errorf("apply postgres schema migrations: %w", migErr)
		}

		invRepo := inventory.NewRepository(pgStore, logger.With("component", "k8s-inventory"))
		var pgSinkErr error
		pgSink, pgSinkErr = postgres.NewSink(pgStore, invRepo, postgres.SinkOptions{
			ClusterID:         cfg.ClusterID,
			NetworkQueueSize:  max(cfg.OutputQueueSize, 2048),
			ResourceQueueSize: max(cfg.OutputQueueSize/2, 1024),
			NetworkBatchSize:  cfg.PostgresBatchSize,
			FlushInterval:     cfg.PostgresFlushInterval,
			Logger:            logger.With("component", "postgres-sink"),
		})
		if pgSinkErr != nil {
			closeSinks(activeSinks)
			return fmt.Errorf("initialize postgres sink: %w", pgSinkErr)
		}
		activeSinks = append(activeSinks, pgSink)

		if cfg.EnableProcessing {
			procEngine = processor.NewEngine(pgStore, processor.Options{
				ClusterID:       cfg.ClusterID,
				ProcessInterval: cfg.ProcessingInterval,
				Retention: processor.RetentionPolicy{
					RawNetworkEvents:   cfg.RetentionRaw,
					NormalizedFlows:    cfg.RetentionNormalized,
					CommunicationEdges: cfg.RetentionEdges,
					ResourceHistory:    cfg.RetentionResourceHistory,
					RawAuditEvents:     cfg.RetentionAuditRaw,
					NormalizedAudit:    cfg.RetentionAuditNormalized,
					AggregatedAudit:    cfg.RetentionAuditAggregated,
					DeleteBatchLimit:   10000,
					StorageBudgetMB:    cfg.StorageBudgetMB,
					StorageWarnPct:     cfg.StorageWarnPct,
					StorageCriticalPct: cfg.StorageCriticalPct,
				},
				RetentionInterval: cfg.RetentionInterval,
				Logger:            logger.With("component", "processor"),
			})
		}
	}

	var sink output.Sink
	if len(activeSinks) == 1 {
		sink = activeSinks[0]
	} else {
		sink, err = output.NewMultiSink(activeSinks...)
		if err != nil {
			closeSinks(activeSinks)
			return fmt.Errorf("initialize multi sink: %w", err)
		}
	}

	defer func() {
		if closeErr := sink.Close(); closeErr != nil {
			logger.Error("error closing output sink", "error", closeErr)
		}
		stats := sink.Stats()
		logger.Info("collector shutdown complete",
			"network_events_written", stats.NetworkEventsWritten,
			"resource_events_written", stats.ResourceEventsWritten,
			"snapshots_written", stats.SnapshotsWritten,
			"dropped_network_events", stats.DroppedNetworkEvents,
			"dropped_resource_events", stats.DroppedResourceEvents,
			"write_errors", stats.WriteErrors,
		)
	}()

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var (
		flowCollector   *hubble.Collector
		configRetriever *kubernetes.Retriever
		auditTailer     *audit.FileTailer
	)

	if cfg.EnableK8s {
		restCfg, err := kubernetes.BuildRESTConfig(cfg.ExecutionMode, cfg.Kubeconfig, cfg.KubeContext)
		if err != nil {
			return fmt.Errorf("configure kubernetes client: %w", err)
		}
		dynClient, discoClient, err := kubernetes.NewClients(restCfg)
		if err != nil {
			return fmt.Errorf("initialize kubernetes clients: %w", err)
		}
		configRetriever, err = kubernetes.NewRetriever(kubernetes.Options{
			ClusterID:                cfg.ClusterID,
			Namespaces:               cfg.FilterNamespaces,
			ResyncPeriod:             cfg.K8sResyncPeriod,
			IncludeConfigMapMetadata: cfg.IncludeConfigMapMetadata,
			Logger:                   logger.With("component", "k8s-retriever"),
		}, dynClient, discoClient, sink)
		if err != nil {
			return fmt.Errorf("initialize kubernetes retriever: %w", err)
		}
		if pgSink != nil {
			pgSink.SetResourceResyncHandler(configRetriever.TriggerResync)
		}
	}

	if cfg.EnableHubble {
		flowCollector, err = hubble.NewCollector(hubble.Options{
			ClusterID:      cfg.ClusterID,
			Address:        cfg.HubbleAddress,
			Insecure:       cfg.HubbleInsecure,
			TLSServerName:  cfg.HubbleTLSServerName,
			TLSCAFile:      cfg.HubbleTLSCAFile,
			TLSCertFile:    cfg.HubbleTLSCertFile,
			TLSKeyFile:     cfg.HubbleTLSKeyFile,
			BackoffInitial: cfg.HubbleBackoffInit,
			BackoffMax:     cfg.HubbleBackoffMax,
			DialTimeout:    cfg.HubbleDialTimeout,
			Filters: hubble.FilterConfig{
				Namespaces: cfg.FilterNamespaces,
				Verdicts:   cfg.FilterVerdicts,
				Protocols:  cfg.FilterProtocols,
				EventTypes: cfg.FilterEventTypes,
			},
			MaxFlowEvents: cfg.MaxFlowEvents,
			OnMaxFlows:    cancelRun,
			Logger:        logger.With("component", "hubble-collector"),
		}, sink)
		if err != nil {
			return fmt.Errorf("initialize hubble collector: %w", err)
		}
	}

	if cfg.EnableAudit {
		if pgStore == nil {
			return errors.New("enable_audit requires storage_mode postgres or both")
		}
		auditRepo := audit.NewRepository(pgStore, logger.With("component", "audit-repo"))
		auditTailer, err = audit.NewFileTailer(audit.TailerOptions{
			ClusterID:           cfg.ClusterID,
			FilePath:            cfg.AuditLogPath,
			LocalCheckpointPath: cfg.AuditCheckpointPath,
			PollInterval:        cfg.AuditPollInterval,
			BatchSize:           cfg.PostgresBatchSize,
			FlushInterval:       cfg.PostgresFlushInterval,
			QueueSize:           cfg.OutputQueueSize,
			ExcludeUsers:        cfg.AuditExcludeUsers,
			Logger:              logger.With("component", "audit-tailer"),
			HealthStore:         pgStore,
		}, auditRepo)
		if err != nil {
			return fmt.Errorf("initialize audit tailer: %w", err)
		}
	}

	errCh := make(chan error, 4)
	var wg sync.WaitGroup

	if flowCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if runErr := flowCollector.Run(runCtx); runErr != nil {
				errCh <- fmt.Errorf("hubble collector: %w", runErr)
				cancelRun()
			}
		}()
	}

	if configRetriever != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if runErr := configRetriever.Run(runCtx); runErr != nil {
				errCh <- fmt.Errorf("kubernetes retriever: %w", runErr)
				cancelRun()
			}
		}()
	}

	if auditTailer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if runErr := auditTailer.Run(runCtx); runErr != nil {
				errCh <- fmt.Errorf("audit tailer: %w", runErr)
				cancelRun()
			}
		}()
	}

	if procEngine != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if runErr := procEngine.Run(runCtx); runErr != nil {
				errCh <- fmt.Errorf("processing engine: %w", runErr)
				cancelRun()
			}
		}()
	}

	wg.Wait()
	close(errCh)

	var errs []error
	for e := range errCh {
		errs = append(errs, e)
	}

	var logArgs []any
	if flowCollector != nil {
		fStats := flowCollector.Stats()
		logArgs = append(logArgs,
			"flows_received", fStats.FlowsReceived,
			"lost_event_notices", fStats.LostEventNotices,
			"stream_interruptions", fStats.StreamInterruptions,
		)
	}
	if configRetriever != nil {
		rStats := configRetriever.Stats()
		logArgs = append(logArgs,
			"k8s_synced", rStats.Synced,
			"k8s_snapshot_events", rStats.SnapshotEvents,
			"k8s_added_events", rStats.AddedEvents,
			"k8s_modified_events", rStats.ModifiedEvents,
			"k8s_deleted_events", rStats.DeletedEvents,
			"k8s_watch_errors", rStats.WatchErrors,
		)
	}
	if auditTailer != nil {
		aStats := auditTailer.Stats()
		logArgs = append(logArgs,
			"audit_lines_read", aStats.LinesRead,
			"audit_events_written", aStats.EventsWritten,
			"audit_parse_errors", aStats.ParseErrors,
			"audit_rotations", aStats.RotationsSeen,
		)
	}
	if procEngine != nil {
		pStats := procEngine.Stats()
		logArgs = append(logArgs,
			"flows_normalized", pStats.FlowsNormalized,
			"flows_aggregated", pStats.FlowsAggregated,
			"identities_reconciled", pStats.IdentitiesResolved,
			"processing_errors", pStats.ProcessingErrors,
			"last_cycle_ms", pStats.LastCycleDurationMs,
		)
	}
	logger.Info("collection components stopped", logArgs...)

	return errors.Join(errs...)
}

func closeSinks(sinks []output.Sink) {
	for _, s := range sinks {
		_ = s.Close()
	}
}
