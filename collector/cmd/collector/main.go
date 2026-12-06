package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/kube-hardening/collector/internal/config"
	"github.com/kube-hardening/collector/internal/hubble"
	"github.com/kube-hardening/collector/internal/kubernetes"
	"github.com/kube-hardening/collector/internal/output"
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

	logger.Info("starting kube-hardening collector",
		"cluster_id", cfg.ClusterID,
		"execution_mode", cfg.ExecutionMode,
		"kube_context", cfg.KubeContext,
		"hubble_address", cfg.HubbleAddress,
		"hubble_insecure", cfg.HubbleInsecure,
		"output_dir", cfg.OutputDir,
		"filter_namespaces", cfg.FilterNamespaces,
		"max_duration", cfg.MaxDuration.String(),
		"max_flow_events", cfg.MaxFlowEvents,
	)

	sink, err := output.NewFileSink(output.FileSinkOptions{
		Dir:          cfg.OutputDir,
		MaxFileBytes: cfg.OutputMaxFileBytes,
		QueueSize:    cfg.OutputQueueSize,
		Logger:       logger.With("component", "output"),
	})
	if err != nil {
		return fmt.Errorf("initialize output sink: %w", err)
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

	restCfg, err := kubernetes.BuildRESTConfig(cfg.ExecutionMode, cfg.Kubeconfig, cfg.KubeContext)
	if err != nil {
		return fmt.Errorf("configure kubernetes client: %w", err)
	}
	dynClient, discoClient, err := kubernetes.NewClients(restCfg)
	if err != nil {
		return fmt.Errorf("initialize kubernetes clients: %w", err)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	if cfg.MaxDuration > 0 {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, cfg.MaxDuration)
		defer cancelTimeout()
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	flowCollector, err := hubble.NewCollector(hubble.Options{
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

	configRetriever, err := kubernetes.NewRetriever(kubernetes.Options{
		ClusterID:                cfg.ClusterID,
		Namespaces:               cfg.FilterNamespaces,
		ResyncPeriod:             cfg.K8sResyncPeriod,
		IncludeConfigMapMetadata: cfg.IncludeConfigMapMetadata,
		Logger:                   logger.With("component", "k8s-retriever"),
	}, dynClient, discoClient, sink)
	if err != nil {
		return fmt.Errorf("initialize kubernetes retriever: %w", err)
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		if runErr := flowCollector.Run(runCtx); runErr != nil {
			errCh <- fmt.Errorf("hubble collector: %w", runErr)
			cancelRun()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if runErr := configRetriever.Run(runCtx); runErr != nil {
			errCh <- fmt.Errorf("kubernetes retriever: %w", runErr)
			cancelRun()
		}
	}()

	wg.Wait()
	close(errCh)

	var errs []error
	for e := range errCh {
		errs = append(errs, e)
	}

	fStats := flowCollector.Stats()
	rStats := configRetriever.Stats()
	logger.Info("collection components stopped",
		"flows_received", fStats.FlowsReceived,
		"lost_event_notices", fStats.LostEventNotices,
		"stream_interruptions", fStats.StreamInterruptions,
		"k8s_synced", rStats.Synced,
		"k8s_snapshot_events", rStats.SnapshotEvents,
		"k8s_added_events", rStats.AddedEvents,
		"k8s_modified_events", rStats.ModifiedEvents,
		"k8s_deleted_events", rStats.DeletedEvents,
		"k8s_watch_errors", rStats.WatchErrors,
	)

	return errors.Join(errs...)
}
