package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	"github.com/kube-hardening/collector/internal/securitycontext"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "context-export error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("context-export", flag.ContinueOnError)
	dsn := fs.String("dsn", os.Getenv("DATABASE_URL"), "PostgreSQL connection DSN (defaults to DATABASE_URL)")
	clusterID := fs.String("cluster-id", envOrDefault("CLUSTER_ID", "security-lab"), "Cluster ID")
	namespace := fs.String("namespace", "", "Target Kubernetes namespace")
	workload := fs.String("workload", "", "Target logical workload name (e.g. frontend)")
	windowDur := fs.Duration("window", 1*time.Hour, "Observation lookback window (e.g. 15m, 1h, 24h)")
	format := fs.String("format", "full", "Output format: full (SecurityContext) or anl (AggregatedNetworkLog only)")
	listWorkloads := fs.Bool("list-workloads", false, "List discovered workloads instead of exporting one workload")
	listEdges := fs.Bool("list-edges", false, "List aggregated communication edges instead of exporting one workload")
	evalAgg := fs.Bool("eval-aggregation", false, "Measure raw vs normalized vs ANL byte and estimated token reduction over the window")
	outPath := fs.String("out", "", "Optional file path to write JSON output (defaults to stdout)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dsn) == "" {
		return fmt.Errorf("postgres DSN is required via --dsn or DATABASE_URL")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := postgres.Open(ctx, postgres.StoreOptions{DSN: *dsn})
	if err != nil {
		return err
	}
	defer store.Close()

	svc := securitycontext.NewService(store)
	now := time.Now().UTC()
	window := aggregation.ObservationWindow{
		Start: now.Add(-*windowDur),
		End:   now,
	}

	var payload any
	switch {
	case *listWorkloads:
		payload, err = svc.ListWorkloads(ctx, *clusterID, *namespace)
	case *listEdges:
		payload, err = svc.ListCommunicationEdges(ctx, *clusterID, *namespace, window)
	case *evalAgg:
		payload, err = evaluateAggregation(ctx, store, svc, *clusterID, *namespace, window)
	default:
		if strings.TrimSpace(*namespace) == "" || strings.TrimSpace(*workload) == "" {
			return fmt.Errorf("--namespace and --workload are required (or pass --list-workloads / --list-edges / --eval-aggregation)")
		}
		secCtx, qErr := svc.GetWorkloadContext(ctx, securitycontext.WorkloadQuery{
			ClusterID:    *clusterID,
			Namespace:    *namespace,
			WorkloadName: *workload,
			Window:       window,
		})
		if qErr != nil {
			return qErr
		}
		if strings.EqualFold(*format, "anl") {
			payload = secCtx.AggregatedNetworkLogs
		} else {
			payload = secCtx
		}
	}
	if err != nil {
		return err
	}

	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON output: %w", err)
	}
	raw = append(raw, '\n')

	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o640); err != nil {
			return fmt.Errorf("write output file %s: %w", *outPath, err)
		}
		fmt.Fprintf(os.Stderr, "Wrote %d bytes to %s\n", len(raw), *outPath)
		return nil
	}
	_, err = os.Stdout.Write(raw)
	return err
}

// AggregationEvalReport quantifies KubeGuard-inspired log preprocessing reduction
// over an identical observation window.
type AggregationEvalReport struct {
	ClusterID                string                        `json:"cluster_id"`
	Namespace                string                        `json:"namespace,omitempty"`
	ObservationWindow        aggregation.ObservationWindow `json:"observation_window"`
	RawFlowEventCount        int64                         `json:"raw_flow_event_count"`
	RawHubbleBytes           int64                         `json:"raw_hubble_bytes"`
	NormalizedFlowCount      int64                         `json:"normalized_flow_count"`
	NormalizedFlowBytes      int64                         `json:"normalized_flow_bytes"`
	AggregatedWorkloadsCount int                           `json:"aggregated_workloads_count"`
	AggregatedEdgesCount     int                           `json:"aggregated_edges_count"`
	AggregatedANLBytes       int64                         `json:"aggregated_anl_bytes"`
	RawToANLReductionPct     float64                       `json:"raw_to_anl_reduction_pct"`
	RawToANLCompressionRatio float64                       `json:"raw_to_anl_compression_ratio"`
	EstimatedRawTokens       int64                         `json:"estimated_raw_tokens_chars_div_4"`
	EstimatedNormalizedToks  int64                         `json:"estimated_normalized_tokens_chars_div_4"`
	EstimatedANLTokens       int64                         `json:"estimated_anl_tokens_chars_div_4"`
	TokenEstimationMethod    string                        `json:"token_estimation_method"`
}

func evaluateAggregation(
	ctx context.Context,
	store *postgres.Store,
	svc *securitycontext.Service,
	clusterID, namespace string,
	window aggregation.ObservationWindow,
) (*AggregationEvalReport, error) {
	report := &AggregationEvalReport{
		ClusterID:             clusterID,
		Namespace:             namespace,
		ObservationWindow:     window,
		TokenEstimationMethod: "heuristic bytes/4 (~4 UTF-8 JSON chars per BPE token)",
	}

	// 1. Measure raw Hubble flow bytes & normalized flow bytes over identical window.
	var (
		rawQuery  string
		normQuery string
		args      []any
	)
	if strings.TrimSpace(namespace) != "" {
		rawQuery = `
			SELECT COUNT(*), COALESCE(SUM(octet_length(ne.original_event::text)), 0)
			FROM network_events ne
			JOIN normalized_flows nf ON nf.network_event_id = ne.id
			WHERE ne.cluster_id = $1
			  AND ne.event_kind = 'flow'
			  AND nf.observed_at >= $2 AND nf.observed_at <= $3
			  AND (nf.src_namespace = $4 OR nf.dst_namespace = $4)
		`
		normQuery = `
			SELECT COUNT(*), COALESCE(SUM(octet_length(row_to_json(nf)::text)), 0)
			FROM normalized_flows nf
			WHERE nf.cluster_id = $1
			  AND nf.observed_at >= $2 AND nf.observed_at <= $3
			  AND (nf.src_namespace = $4 OR nf.dst_namespace = $4)
		`
		args = []any{clusterID, window.Start.UTC(), window.End.UTC(), namespace}
	} else {
		rawQuery = `
			SELECT COUNT(*), COALESCE(SUM(octet_length(ne.original_event::text)), 0)
			FROM network_events ne
			JOIN normalized_flows nf ON nf.network_event_id = ne.id
			WHERE ne.cluster_id = $1
			  AND ne.event_kind = 'flow'
			  AND nf.observed_at >= $2 AND nf.observed_at <= $3
		`
		normQuery = `
			SELECT COUNT(*), COALESCE(SUM(octet_length(row_to_json(nf)::text)), 0)
			FROM normalized_flows nf
			WHERE nf.cluster_id = $1
			  AND nf.observed_at >= $2 AND nf.observed_at <= $3
		`
		args = []any{clusterID, window.Start.UTC(), window.End.UTC()}
	}

	if err := store.Pool().QueryRow(ctx, rawQuery, args...).Scan(&report.RawFlowEventCount, &report.RawHubbleBytes); err != nil {
		return nil, fmt.Errorf("measure raw flow bytes: %w", err)
	}
	if err := store.Pool().QueryRow(ctx, normQuery, args...).Scan(&report.NormalizedFlowCount, &report.NormalizedFlowBytes); err != nil {
		return nil, fmt.Errorf("measure normalized flow bytes: %w", err)
	}

	// 2. Build ANLs for all workloads in scope and measure compact JSON size.
	workloads, err := svc.ListWorkloads(ctx, clusterID, namespace)
	if err != nil {
		return nil, err
	}
	edges, err := svc.ListCommunicationEdges(ctx, clusterID, namespace, window)
	if err != nil {
		return nil, err
	}
	report.AggregatedEdgesCount = len(edges)

	seenWorkload := make(map[string]bool)
	anls := make([]aggregation.AggregatedNetworkLog, 0, len(workloads))
	for _, w := range workloads {
		if w.DeletedAt != nil {
			continue
		}
		key := w.Namespace + "/" + w.Name
		if seenWorkload[key] {
			continue
		}
		seenWorkload[key] = true
		secCtx, qErr := svc.GetWorkloadContext(ctx, securitycontext.WorkloadQuery{
			ClusterID:    clusterID,
			Namespace:    w.Namespace,
			WorkloadName: w.Name,
			Window:       window,
			HistoryLimit: 1,
		})
		if qErr != nil {
			continue
		}
		anls = append(anls, secCtx.AggregatedNetworkLogs)
	}
	report.AggregatedWorkloadsCount = len(anls)

	anlBytes, err := json.Marshal(anls)
	if err != nil {
		return nil, err
	}
	report.AggregatedANLBytes = int64(len(anlBytes))

	if report.RawHubbleBytes > 0 {
		report.RawToANLReductionPct = (1.0 - float64(report.AggregatedANLBytes)/float64(report.RawHubbleBytes)) * 100.0
		if report.AggregatedANLBytes > 0 {
			report.RawToANLCompressionRatio = float64(report.RawHubbleBytes) / float64(report.AggregatedANLBytes)
		}
	}
	report.EstimatedRawTokens = report.RawHubbleBytes / 4
	report.EstimatedNormalizedToks = report.NormalizedFlowBytes / 4
	report.EstimatedANLTokens = report.AggregatedANLBytes / 4

	return report, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
