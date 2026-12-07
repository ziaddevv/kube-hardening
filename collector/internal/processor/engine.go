package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	"github.com/kube-hardening/collector/internal/audit"
	"github.com/kube-hardening/collector/internal/identity"
	"github.com/kube-hardening/collector/internal/normalization"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// RetentionPolicy configures bounded cleanup windows for each historical table.
// Current Kubernetes resource inventory (resources table) is NEVER deleted by retention.
type RetentionPolicy struct {
	RawNetworkEvents    time.Duration
	NormalizedFlows     time.Duration
	CommunicationEdges  time.Duration
	ResourceHistory     time.Duration
	RawAuditEvents      time.Duration
	NormalizedAudit     time.Duration
	AggregatedAudit     time.Duration
	DeleteBatchLimit    int
	StorageBudgetMB     int64
	StorageWarnPct      int
	StorageCriticalPct  int
}

// DefaultRetentionPolicy returns realistic local development defaults sized for a 2 GiB PVC.
func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		RawNetworkEvents:   1 * time.Hour,
		NormalizedFlows:    2 * time.Hour,
		CommunicationEdges: 7 * 24 * time.Hour,
		ResourceHistory:    7 * 24 * time.Hour,
		RawAuditEvents:     2 * time.Hour,
		NormalizedAudit:    6 * time.Hour,
		AggregatedAudit:    7 * 24 * time.Hour,
		DeleteBatchLimit:   10000,
		StorageBudgetMB:    2048,
		StorageWarnPct:     70,
		StorageCriticalPct: 85,
	}
}

// Options configures the incremental normalization, identity resolution,
// communication aggregation, and retention engine.
type Options struct {
	ClusterID          string
	ProcessInterval    time.Duration
	ReconcileInterval  time.Duration
	RetentionInterval  time.Duration
	NormalizeBatchSize int
	AggregateBatchSize int
	AggregationWindow  time.Duration
	Retention          RetentionPolicy
	Logger             *slog.Logger
}

// EngineStats tracks runtime processing throughput and latency metrics.
type EngineStats struct {
	FlowsNormalized     uint64
	FlowsAggregated     uint64
	IdentitiesResolved  uint64
	RetentionRuns       uint64
	ProcessingErrors    uint64
	LastCycleDurationMs int64
}

// RetentionResult reports how many rows were pruned and whether any processing gaps were observed.
type RetentionResult struct {
	RawDeleted             int64
	NormalizedDeleted      int64
	EdgesDeleted           int64
	ResourceHistoryDeleted int64
	UnprocessedRawGaps     int64
	UnaggregatedFlowGaps   int64
	DatabaseSizeBytes      int64
	StorageUsagePct        float64
	StorageStatus          string
}

// Engine runs incremental, restart-safe normalization, identity resolution,
// communication aggregation, and bounded data retention against PostgreSQL.
type Engine struct {
	store     *postgres.Store
	resolver  *identity.Resolver
	auditRepo *audit.Repository
	opts      Options
	logger    *slog.Logger

	flowsNormalized    atomic.Uint64
	flowsAggregated    atomic.Uint64
	identitiesResolved atomic.Uint64
	retentionRuns      atomic.Uint64
	processingErrors   atomic.Uint64
	lastCycleMs        atomic.Int64
}

// NewEngine constructs a PostgreSQL-backed processing engine.
func NewEngine(store *postgres.Store, opts Options) *Engine {
	if opts.ProcessInterval <= 0 {
		opts.ProcessInterval = 2 * time.Second
	}
	if opts.ReconcileInterval <= 0 {
		opts.ReconcileInterval = 15 * time.Second
	}
	if opts.RetentionInterval <= 0 {
		opts.RetentionInterval = 5 * time.Minute
	}
	if opts.NormalizeBatchSize <= 0 {
		opts.NormalizeBatchSize = 250
	}
	if opts.AggregateBatchSize <= 0 {
		opts.AggregateBatchSize = 500
	}
	if opts.AggregationWindow <= 0 {
		opts.AggregationWindow = aggregation.DefaultWindowSize
	}
	if opts.Retention.DeleteBatchLimit <= 0 {
		opts.Retention.DeleteBatchLimit = 10000
	}
	if opts.Retention.StorageBudgetMB <= 0 {
		opts.Retention.StorageBudgetMB = 2048
	}
	if opts.Retention.StorageWarnPct <= 0 {
		opts.Retention.StorageWarnPct = 70
	}
	if opts.Retention.StorageCriticalPct <= 0 {
		opts.Retention.StorageCriticalPct = 85
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	if opts.Retention.RawAuditEvents <= 0 {
		opts.Retention.RawAuditEvents = 2 * time.Hour
	}
	if opts.Retention.NormalizedAudit <= 0 {
		opts.Retention.NormalizedAudit = 6 * time.Hour
	}
	if opts.Retention.AggregatedAudit <= 0 {
		opts.Retention.AggregatedAudit = 7 * 24 * time.Hour
	}

	return &Engine{
		store:     store,
		resolver:  identity.NewResolver(identity.NewPostgresLookup(store)),
		auditRepo: audit.NewRepository(store, opts.Logger.With("subcomponent", "audit-processor")),
		opts:      opts,
		logger:    opts.Logger,
	}
}

// Run executes continuous processing cycles until ctx is canceled, performing one
// final drain cycle during graceful shutdown so recently ingested data is processed.
func (e *Engine) Run(ctx context.Context) error {
	processTicker := time.NewTicker(e.opts.ProcessInterval)
	reconcileTicker := time.NewTicker(e.opts.ReconcileInterval)
	retentionTicker := time.NewTicker(e.opts.RetentionInterval)
	defer processTicker.Stop()
	defer reconcileTicker.Stop()
	defer retentionTicker.Stop()

	e.logger.Info("starting Phase 3 processing engine",
		"cluster_id", e.opts.ClusterID,
		"process_interval", e.opts.ProcessInterval.String(),
		"reconcile_interval", e.opts.ReconcileInterval.String(),
		"retention_interval", e.opts.RetentionInterval.String(),
	)

	// Run an initial catch-up pass right away on startup (restart-safe).
	e.runProcessCycle(ctx)
	if _, err := e.auditRepo.SyncServiceAccountWorkloads(ctx, e.opts.ClusterID); err != nil && ctx.Err() == nil {
		e.logger.Warn("initial serviceaccount workload mapping sync error", "error", err)
	}

	for {
		select {
		case <-ctx.Done():
			drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			e.runProcessCycle(drainCtx)
			cancel()
			return nil
		case <-processTicker.C:
			e.runProcessCycle(ctx)
		case <-reconcileTicker.C:
			if resolved, err := e.ReconcileUnresolved(ctx); err != nil && ctx.Err() == nil {
				e.processingErrors.Add(1)
				e.logger.Warn("identity reconciliation error", "error", err)
			} else if resolved > 0 {
				e.logger.Info("reconciled previously unresolved flow identities", "reconciled", resolved)
			}
			if _, err := e.auditRepo.SyncServiceAccountWorkloads(ctx, e.opts.ClusterID); err != nil && ctx.Err() == nil {
				e.processingErrors.Add(1)
				e.logger.Warn("serviceaccount workload mapping sync error", "error", err)
			}
		case <-retentionTicker.C:
			if res, err := e.RunRetention(ctx); err != nil && ctx.Err() == nil {
				e.processingErrors.Add(1)
				e.logger.Warn("retention cleanup error", "error", err)
			} else if res.RawDeleted+res.NormalizedDeleted+res.EdgesDeleted+res.ResourceHistoryDeleted > 0 {
				e.logger.Info("completed retention cleanup",
					"raw_deleted", res.RawDeleted,
					"normalized_deleted", res.NormalizedDeleted,
					"edges_deleted", res.EdgesDeleted,
					"history_deleted", res.ResourceHistoryDeleted,
				)
			}
		}
	}
}

func (e *Engine) runProcessCycle(ctx context.Context) {
	start := time.Now()
	// Drain up to a few batches per cycle to keep latency low without starving shutdown.
	for i := 0; i < 4; i++ {
		if ctx.Err() != nil {
			return
		}
		n, err := e.NormalizeBatch(ctx)
		if err != nil {
			if ctx.Err() == nil {
				e.processingErrors.Add(1)
				e.logger.Warn("normalization batch failed", "error", err)
			}
			break
		}
		if n < e.opts.NormalizeBatchSize {
			break
		}
	}
	for i := 0; i < 4; i++ {
		if ctx.Err() != nil {
			return
		}
		n, err := e.AggregateBatch(ctx)
		if err != nil {
			if ctx.Err() == nil {
				e.processingErrors.Add(1)
				e.logger.Warn("aggregation batch failed", "error", err)
			}
			break
		}
		if n < e.opts.AggregateBatchSize {
			break
		}
	}
	// Phase 7B: Incrementally normalize and aggregate Kubernetes audit logs.
	for i := 0; i < 4; i++ {
		if ctx.Err() != nil {
			return
		}
		n, err := e.auditRepo.NormalizeBatch(ctx, e.opts.ClusterID, e.opts.NormalizeBatchSize)
		if err != nil {
			if ctx.Err() == nil {
				e.processingErrors.Add(1)
				e.logger.Warn("audit normalization batch failed", "error", err)
			}
			break
		}
		if n < e.opts.NormalizeBatchSize {
			break
		}
	}
	for i := 0; i < 4; i++ {
		if ctx.Err() != nil {
			return
		}
		n, err := e.auditRepo.AggregateBatch(ctx, e.opts.ClusterID, e.opts.AggregateBatchSize)
		if err != nil {
			if ctx.Err() == nil {
				e.processingErrors.Add(1)
				e.logger.Warn("audit aggregation batch failed", "error", err)
			}
			break
		}
		if n < e.opts.AggregateBatchSize {
			break
		}
	}
	e.lastCycleMs.Store(time.Since(start).Milliseconds())
}

// NormalizeBatch pulls unnormalized raw flow rows, normalizes and resolves
// identities, inserts into normalized_flows (ON CONFLICT DO NOTHING), and
// advances the normalized_at watermark inside a single transaction.
func (e *Engine) NormalizeBatch(ctx context.Context) (int, error) {
	rows, err := e.store.Pool().Query(ctx, `
		SELECT id, cluster_id, observed_at, collected_at, original_event
		FROM network_events
		WHERE cluster_id = $1
		  AND event_kind = 'flow'
		  AND normalized_at IS NULL
		ORDER BY id ASC
		LIMIT $2
	`, e.opts.ClusterID, e.opts.NormalizeBatchSize)
	if err != nil {
		return 0, fmt.Errorf("select unnormalized network_events: %w", err)
	}

	type rawRow struct {
		id          int64
		clusterID   string
		observedAt  *time.Time
		collectedAt time.Time
		rawJSON     []byte
	}
	var pending []rawRow
	for rows.Next() {
		var r rawRow
		if scanErr := rows.Scan(&r.id, &r.clusterID, &r.observedAt, &r.collectedAt, &r.rawJSON); scanErr != nil {
			rows.Close()
			return 0, fmt.Errorf("scan unnormalized network_event: %w", scanErr)
		}
		pending = append(pending, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(pending) == 0 {
		return 0, nil
	}

	normalized := make([]normalization.NormalizedFlow, 0, len(pending))
	processedIDs := make([]int64, 0, len(pending))

	for _, r := range pending {
		nf, normErr := normalization.NormalizeFlow(r.id, r.clusterID, r.observedAt, r.collectedAt, r.rawJSON)
		if normErr != nil {
			e.logger.Warn("skipping malformed flow during normalization", "network_event_id", r.id, "error", normErr)
			processedIDs = append(processedIDs, r.id)
			continue
		}
		if resErr := e.resolver.ResolveFlow(ctx, &nf); resErr != nil {
			return 0, fmt.Errorf("resolve identities for network_event %d: %w", r.id, resErr)
		}
		normalized = append(normalized, nf)
		processedIDs = append(processedIDs, r.id)
	}

	tx, err := e.store.Pool().Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin normalize tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, nf := range normalized {
		srcDNS := marshalStringSlice(nf.Source.DNSNames)
		dstDNS := marshalStringSlice(nf.Destination.DNSNames)
		var tcpFlagsJSON any
		if len(nf.TCPFlags) > 0 {
			if b, mErr := json.Marshal(nf.TCPFlags); mErr == nil {
				tcpFlagsJSON = string(b)
			}
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO normalized_flows (
				network_event_id, cluster_id, observed_at, collected_at,
				src_ip, dst_ip, ip_version,
				src_endpoint_type, dst_endpoint_type,
				src_namespace, dst_namespace,
				src_pod_name, dst_pod_name,
				src_pod_uid, dst_pod_uid,
				src_workload_id, dst_workload_id,
				src_workload_kind, src_workload_name,
				dst_workload_kind, dst_workload_name,
				src_endpoint_key, dst_endpoint_key,
				src_identity_status, dst_identity_status,
				src_cilium_identity, dst_cilium_identity,
				src_dns_names, dst_dns_names,
				protocol, src_port, dst_port, tcp_flags,
				verdict, drop_reason, traffic_direction, observation_point, reply_status
			) VALUES (
				$1, $2, $3, $4,
				$5, $6, $7,
				$8, $9,
				$10, $11,
				$12, $13,
				$14, $15,
				$16, $17,
				$18, $19,
				$20, $21,
				$22, $23,
				$24, $25,
				$26, $27,
				$28::jsonb, $29::jsonb,
				$30, $31, $32, $33::jsonb,
				$34, $35, $36, $37, $38
			)
			ON CONFLICT (network_event_id) DO NOTHING
		`, nf.NetworkEventID, nf.ClusterID, nf.ObservedAt, nf.CollectedAt,
			nf.Source.IP, nf.Destination.IP, nf.IPVersion,
			nf.Source.EndpointType, nf.Destination.EndpointType,
			nf.Source.Namespace, nf.Destination.Namespace,
			nf.Source.PodName, nf.Destination.PodName,
			nf.Source.PodUID, nf.Destination.PodUID,
			nf.Source.WorkloadID, nf.Destination.WorkloadID,
			nf.Source.WorkloadKind, nf.Source.WorkloadName,
			nf.Destination.WorkloadKind, nf.Destination.WorkloadName,
			nf.Source.EndpointKey, nf.Destination.EndpointKey,
			nf.Source.IdentityStatus, nf.Destination.IdentityStatus,
			nf.Source.CiliumIdentity, nf.Destination.CiliumIdentity,
			srcDNS, dstDNS,
			nf.Protocol, nf.SrcPort, nf.DstPort, tcpFlagsJSON,
			nf.Verdict, nf.DropReason, nf.TrafficDirection, nf.ObservationPoint, nf.ReplyStatus)
		if err != nil {
			return 0, fmt.Errorf("insert normalized_flow for event %d: %w", nf.NetworkEventID, err)
		}
	}

	if _, err := tx.Exec(ctx, `UPDATE network_events SET normalized_at = NOW() WHERE id = ANY($1)`, processedIDs); err != nil {
		return 0, fmt.Errorf("mark network_events normalized: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit normalize tx: %w", err)
	}

	e.flowsNormalized.Add(uint64(len(normalized)))
	return len(pending), nil
}

// ReconcileUnresolved retries identity resolution for previously unresolved flows
// (for example, network observations that arrived before Kubernetes Pod metadata synced).
// When an already-aggregated flow resolves to a logical workload, its stale
// unresolved communication_edges bucket is decremented (and deleted if empty)
// and aggregated_at is cleared so the next AggregateBatch inserts the corrected edge.
func (e *Engine) ReconcileUnresolved(ctx context.Context) (int, error) {
	rows, err := e.store.Pool().Query(ctx, `
		SELECT id, network_event_id, cluster_id, observed_at, collected_at,
		       src_ip, dst_ip, src_endpoint_type, dst_endpoint_type,
		       src_namespace, dst_namespace, src_pod_name, dst_pod_name,
		       src_endpoint_key, dst_endpoint_key, src_identity_status, dst_identity_status,
		       protocol, dst_port, verdict, drop_reason, reply_status, aggregated_at
		FROM normalized_flows
		WHERE cluster_id = $1
		  AND (src_identity_status = 'unresolved' OR dst_identity_status = 'unresolved')
		ORDER BY observed_at DESC
		LIMIT $2
	`, e.opts.ClusterID, e.opts.NormalizeBatchSize)
	if err != nil {
		return 0, err
	}

	type pendingRec struct {
		id           int64
		nf           normalization.NormalizedFlow
		oldSrcKey    string
		oldDstKey    string
		aggregatedAt *time.Time
	}
	var items []pendingRec
	for rows.Next() {
		var p pendingRec
		if scanErr := rows.Scan(
			&p.id, &p.nf.NetworkEventID, &p.nf.ClusterID, &p.nf.ObservedAt, &p.nf.CollectedAt,
			&p.nf.Source.IP, &p.nf.Destination.IP, &p.nf.Source.EndpointType, &p.nf.Destination.EndpointType,
			&p.nf.Source.Namespace, &p.nf.Destination.Namespace, &p.nf.Source.PodName, &p.nf.Destination.PodName,
			&p.nf.Source.EndpointKey, &p.nf.Destination.EndpointKey, &p.nf.Source.IdentityStatus, &p.nf.Destination.IdentityStatus,
			&p.nf.Protocol, &p.nf.DstPort, &p.nf.Verdict, &p.nf.DropReason, &p.nf.ReplyStatus, &p.aggregatedAt,
		); scanErr != nil {
			rows.Close()
			return 0, scanErr
		}
		p.oldSrcKey = p.nf.Source.EndpointKey
		p.oldDstKey = p.nf.Destination.EndpointKey
		items = append(items, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	reconciled := 0
	for _, item := range items {
		oldSrc := item.nf.Source.IdentityStatus
		oldDst := item.nf.Destination.IdentityStatus
		if err := e.resolver.ResolveFlow(ctx, &item.nf); err != nil {
			return reconciled, err
		}
		if item.nf.Source.IdentityStatus == oldSrc && item.nf.Destination.IdentityStatus == oldDst {
			continue
		}

		tx, txErr := e.store.Pool().Begin(ctx)
		if txErr != nil {
			return reconciled, txErr
		}

		// If the flow was previously aggregated under stale unresolved endpoint keys,
		// decrement/prune the stale edge row and clear aggregated_at for clean re-aggregation.
		resetAgg := false
		if item.aggregatedAt != nil && item.nf.ReplyStatus != normalization.ReplyStatusReply &&
			(item.oldSrcKey != item.nf.Source.EndpointKey || item.oldDstKey != item.nf.Destination.EndpointKey) {
			resetAgg = true
			dstPortVal := aggregation.PortNone
			if item.nf.DstPort != nil {
				dstPortVal = *item.nf.DstPort
			}
			var fwdDec, dropDec, otherDec int64
			switch item.nf.Verdict {
			case "FORWARDED":
				fwdDec = 1
			case "DROPPED":
				dropDec = 1
			default:
				otherDec = 1
			}
			// Match the bucket covering item.nf.ObservedAt (works for both 5m and legacy 1h buckets).
			if _, decErr := tx.Exec(ctx, `
				UPDATE communication_edges
				SET forwarded_observations = GREATEST(0, forwarded_observations - $7),
				    dropped_observations = GREATEST(0, dropped_observations - $8),
				    other_verdict_observations = GREATEST(0, other_verdict_observations - $9)
				WHERE cluster_id = $1
				  AND window_start <= $2 AND window_end > $2
				  AND src_endpoint_key = $3
				  AND dst_endpoint_key = $4
				  AND protocol = $5
				  AND dst_port = $6
			`, item.nf.ClusterID, item.nf.ObservedAt.UTC(), item.oldSrcKey, item.oldDstKey, item.nf.Protocol, dstPortVal, fwdDec, dropDec, otherDec); decErr != nil {
				_ = tx.Rollback(ctx)
				return reconciled, decErr
			}
			if _, delErr := tx.Exec(ctx, `
				DELETE FROM communication_edges
				WHERE cluster_id = $1
				  AND window_start <= $2 AND window_end > $2
				  AND src_endpoint_key = $3
				  AND dst_endpoint_key = $4
				  AND protocol = $5
				  AND dst_port = $6
				  AND forwarded_observations = 0
				  AND dropped_observations = 0
				  AND other_verdict_observations = 0
			`, item.nf.ClusterID, item.nf.ObservedAt.UTC(), item.oldSrcKey, item.oldDstKey, item.nf.Protocol, dstPortVal); delErr != nil {
				_ = tx.Rollback(ctx)
				return reconciled, delErr
			}
		}

		_, err := tx.Exec(ctx, `
			UPDATE normalized_flows
			SET src_endpoint_type = $2, dst_endpoint_type = $3,
			    src_namespace = $4, dst_namespace = $5,
			    src_pod_name = $6, dst_pod_name = $7,
			    src_pod_uid = $8, dst_pod_uid = $9,
			    src_workload_id = $10, dst_workload_id = $11,
			    src_workload_kind = $12, src_workload_name = $13,
			    dst_workload_kind = $14, dst_workload_name = $15,
			    src_endpoint_key = $16, dst_endpoint_key = $17,
			    src_identity_status = $18, dst_identity_status = $19,
			    aggregated_at = CASE WHEN $20 THEN NULL ELSE aggregated_at END
			WHERE id = $1
		`, item.id,
			item.nf.Source.EndpointType, item.nf.Destination.EndpointType,
			item.nf.Source.Namespace, item.nf.Destination.Namespace,
			item.nf.Source.PodName, item.nf.Destination.PodName,
			item.nf.Source.PodUID, item.nf.Destination.PodUID,
			item.nf.Source.WorkloadID, item.nf.Destination.WorkloadID,
			item.nf.Source.WorkloadKind, item.nf.Source.WorkloadName,
			item.nf.Destination.WorkloadKind, item.nf.Destination.WorkloadName,
			item.nf.Source.EndpointKey, item.nf.Destination.EndpointKey,
			item.nf.Source.IdentityStatus, item.nf.Destination.IdentityStatus,
			resetAgg)
		if err != nil {
			_ = tx.Rollback(ctx)
			return reconciled, err
		}
		if err := tx.Commit(ctx); err != nil {
			return reconciled, err
		}
		reconciled++
		e.identitiesResolved.Add(1)
	}
	return reconciled, nil
}

// AggregateBatch aggregates unaggregated normalized_flows into communication_edges
// atomically with marking normalized_flows.aggregated_at so restarts never double-count.
func (e *Engine) AggregateBatch(ctx context.Context) (int, error) {
	rows, err := e.store.Pool().Query(ctx, `
		SELECT id, network_event_id, cluster_id, observed_at, collected_at,
		       src_endpoint_key, dst_endpoint_key,
		       src_endpoint_type, dst_endpoint_type,
		       src_namespace, dst_namespace,
		       src_workload_kind, src_workload_name,
		       dst_workload_kind, dst_workload_name,
		       src_workload_id, dst_workload_id,
		       dst_dns_names, protocol, dst_port,
		       verdict, drop_reason, traffic_direction, reply_status
		FROM normalized_flows
		WHERE cluster_id = $1
		  AND aggregated_at IS NULL
		ORDER BY id ASC
		LIMIT $2
	`, e.opts.ClusterID, e.opts.AggregateBatchSize)
	if err != nil {
		return 0, fmt.Errorf("select unaggregated normalized_flows: %w", err)
	}

	var (
		flowIDs []int64
		flows   []normalization.NormalizedFlow
	)
	for rows.Next() {
		var (
			id     int64
			nf     normalization.NormalizedFlow
			dnsRaw []byte
		)
		if scanErr := rows.Scan(
			&id, &nf.NetworkEventID, &nf.ClusterID, &nf.ObservedAt, &nf.CollectedAt,
			&nf.Source.EndpointKey, &nf.Destination.EndpointKey,
			&nf.Source.EndpointType, &nf.Destination.EndpointType,
			&nf.Source.Namespace, &nf.Destination.Namespace,
			&nf.Source.WorkloadKind, &nf.Source.WorkloadName,
			&nf.Destination.WorkloadKind, &nf.Destination.WorkloadName,
			&nf.Source.WorkloadID, &nf.Destination.WorkloadID,
			&dnsRaw, &nf.Protocol, &nf.DstPort,
			&nf.Verdict, &nf.DropReason, &nf.TrafficDirection, &nf.ReplyStatus,
		); scanErr != nil {
			rows.Close()
			return 0, fmt.Errorf("scan normalized_flow: %w", scanErr)
		}
		if len(dnsRaw) > 0 {
			_ = json.Unmarshal(dnsRaw, &nf.Destination.DNSNames)
		}
		flowIDs = append(flowIDs, id)
		flows = append(flows, nf)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(flows) == 0 {
		return 0, nil
	}

	edges := aggregation.AggregateFlows(flows, e.opts.AggregationWindow)

	tx, err := e.store.Pool().Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin aggregate tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := aggregation.UpsertEdgesTx(ctx, tx, edges); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE normalized_flows SET aggregated_at = NOW() WHERE id = ANY($1)`, flowIDs); err != nil {
		return 0, fmt.Errorf("mark normalized_flows aggregated: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit aggregate tx: %w", err)
	}

	e.flowsAggregated.Add(uint64(len(flows)))
	return len(flows), nil
}

// RunRetention performs bounded retention cleanup on historical tables while:
//   - NEVER deleting current inventory records in resources.
//   - Avoiding silent deletion of unprocessed observations (recording retention_gap
//     in collection_health if backlog rows exceed retention).
func (e *Engine) RunRetention(ctx context.Context) (RetentionResult, error) {
	var res RetentionResult
	now := time.Now().UTC()
	limit := e.opts.Retention.DeleteBatchLimit

	if e.opts.Retention.RawNetworkEvents > 0 {
		cutoff := now.Add(-e.opts.Retention.RawNetworkEvents)
		// Check for any unprocessed raw flows older than cutoff before deleting processed ones.
		_ = e.store.Pool().QueryRow(ctx, `
			SELECT COUNT(*) FROM network_events
			WHERE cluster_id = $1 AND collected_at < $2 AND event_kind = 'flow' AND normalized_at IS NULL
		`, e.opts.ClusterID, cutoff).Scan(&res.UnprocessedRawGaps)

		for pass := 0; pass < 3; pass++ {
			tag, err := e.store.Pool().Exec(ctx, `
				WITH victims AS (
					SELECT id FROM network_events
					WHERE cluster_id = $1
					  AND collected_at < $2
					  AND (normalized_at IS NOT NULL OR event_kind <> 'flow')
					ORDER BY id ASC
					LIMIT $3
				)
				DELETE FROM network_events WHERE id IN (SELECT id FROM victims)
			`, e.opts.ClusterID, cutoff, limit)
			if err != nil {
				return res, fmt.Errorf("retention network_events: %w", err)
			}
			res.RawDeleted += tag.RowsAffected()
			if tag.RowsAffected() < int64(limit) {
				break
			}
		}
	}

	if e.opts.Retention.NormalizedFlows > 0 {
		cutoff := now.Add(-e.opts.Retention.NormalizedFlows)
		_ = e.store.Pool().QueryRow(ctx, `
			SELECT COUNT(*) FROM normalized_flows
			WHERE cluster_id = $1 AND observed_at < $2 AND aggregated_at IS NULL
		`, e.opts.ClusterID, cutoff).Scan(&res.UnaggregatedFlowGaps)

		for pass := 0; pass < 3; pass++ {
			tag, err := e.store.Pool().Exec(ctx, `
				WITH victims AS (
					SELECT id FROM normalized_flows
					WHERE cluster_id = $1
					  AND observed_at < $2
					  AND aggregated_at IS NOT NULL
					ORDER BY id ASC
					LIMIT $3
				)
				DELETE FROM normalized_flows WHERE id IN (SELECT id FROM victims)
			`, e.opts.ClusterID, cutoff, limit)
			if err != nil {
				return res, fmt.Errorf("retention normalized_flows: %w", err)
			}
			res.NormalizedDeleted += tag.RowsAffected()
			if tag.RowsAffected() < int64(limit) {
				break
			}
		}
	}

	if e.opts.Retention.CommunicationEdges > 0 {
		cutoff := now.Add(-e.opts.Retention.CommunicationEdges)
		tag, err := e.store.Pool().Exec(ctx, `
			WITH victims AS (
				SELECT id FROM communication_edges
				WHERE cluster_id = $1 AND window_end < $2
				ORDER BY id ASC
				LIMIT $3
			)
			DELETE FROM communication_edges WHERE id IN (SELECT id FROM victims)
		`, e.opts.ClusterID, cutoff, limit)
		if err != nil {
			return res, fmt.Errorf("retention communication_edges: %w", err)
		}
		res.EdgesDeleted = tag.RowsAffected()
	}

	if e.opts.Retention.ResourceHistory > 0 {
		cutoff := now.Add(-e.opts.Retention.ResourceHistory)
		tag, err := e.store.Pool().Exec(ctx, `
			WITH victims AS (
				SELECT id FROM resource_history
				WHERE cluster_id = $1 AND collected_at < $2
				ORDER BY id ASC
				LIMIT $3
			)
			DELETE FROM resource_history WHERE id IN (SELECT id FROM victims)
		`, e.opts.ClusterID, cutoff, limit)
		if err != nil {
			return res, fmt.Errorf("retention resource_history: %w", err)
		}
		res.ResourceHistoryDeleted = tag.RowsAffected()
	}

	if res.UnprocessedRawGaps > 0 || res.UnaggregatedFlowGaps > 0 {
		_ = e.store.RecordHealth(ctx, postgres.HealthRecord{
			ClusterID: e.opts.ClusterID,
			Component: "retention",
			EventType: "retention_gap",
			Severity:  "warn",
			Count:     res.UnprocessedRawGaps + res.UnaggregatedFlowGaps,
			Message:   "Skipped deleting aged observations that have not completed dependent processing",
			Details: map[string]any{
				"unprocessed_raw_flows":   res.UnprocessedRawGaps,
				"unaggregated_norm_flows": res.UnaggregatedFlowGaps,
			},
		})
	}

	totalDeleted := res.RawDeleted + res.NormalizedDeleted + res.EdgesDeleted + res.ResourceHistoryDeleted
	if totalDeleted > 0 {
		_ = e.store.RecordHealth(ctx, postgres.HealthRecord{
			ClusterID: e.opts.ClusterID,
			Component: "retention",
			EventType: "retention_deleted",
			Severity:  "info",
			Count:     totalDeleted,
			Message:   "Completed bounded historical data retention cleanup",
			Details: map[string]any{
				"raw_deleted":              res.RawDeleted,
				"normalized_deleted":       res.NormalizedDeleted,
				"edges_deleted":            res.EdgesDeleted,
				"resource_history_deleted": res.ResourceHistoryDeleted,
			},
		})
	}

	// Monitor database storage consumption against the configured PVC volume budget.
	var dbBytes int64
	if sizeErr := e.store.Pool().QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&dbBytes); sizeErr == nil {
		res.DatabaseSizeBytes = dbBytes
		budgetBytes := e.opts.Retention.StorageBudgetMB * 1024 * 1024
		if budgetBytes > 0 {
			res.StorageUsagePct = (float64(dbBytes) / float64(budgetBytes)) * 100.0
			switch {
			case res.StorageUsagePct >= float64(e.opts.Retention.StorageCriticalPct):
				res.StorageStatus = "critical"
				_ = e.store.RecordHealth(ctx, postgres.HealthRecord{
					ClusterID: e.opts.ClusterID,
					Component: "retention",
					EventType: "storage_critical",
					Severity:  "error",
					Count:     1,
					Message:   fmt.Sprintf("PostgreSQL storage usage %.1f%% exceeds critical threshold (%d%% of %d MiB budget)", res.StorageUsagePct, e.opts.Retention.StorageCriticalPct, e.opts.Retention.StorageBudgetMB),
					Details:   map[string]any{"database_size_bytes": dbBytes, "budget_bytes": budgetBytes, "usage_pct": res.StorageUsagePct},
				})
			case res.StorageUsagePct >= float64(e.opts.Retention.StorageWarnPct):
				res.StorageStatus = "warning"
				_ = e.store.RecordHealth(ctx, postgres.HealthRecord{
					ClusterID: e.opts.ClusterID,
					Component: "retention",
					EventType: "storage_warning",
					Severity:  "warn",
					Count:     1,
					Message:   fmt.Sprintf("PostgreSQL storage usage %.1f%% exceeds warning threshold (%d%% of %d MiB budget)", res.StorageUsagePct, e.opts.Retention.StorageWarnPct, e.opts.Retention.StorageBudgetMB),
					Details:   map[string]any{"database_size_bytes": dbBytes, "budget_bytes": budgetBytes, "usage_pct": res.StorageUsagePct},
				})
			default:
				res.StorageStatus = "ok"
			}
		}
	}

	// Prune bounded audit tables so audit ingestion cannot exhaust the 2 GiB PVC.
	if auditRetErr := e.auditRepo.PruneRetention(ctx, e.opts.ClusterID, e.opts.Retention.RawAuditEvents, e.opts.Retention.NormalizedAudit, e.opts.Retention.AggregatedAudit); auditRetErr != nil {
		e.logger.Warn("audit retention cleanup failed", "error", auditRetErr)
	}

	e.retentionRuns.Add(1)
	return res, nil
}

// Stats returns current processing engine counters.
func (e *Engine) Stats() EngineStats {
	return EngineStats{
		FlowsNormalized:     e.flowsNormalized.Load(),
		FlowsAggregated:     e.flowsAggregated.Load(),
		IdentitiesResolved:  e.identitiesResolved.Load(),
		RetentionRuns:       e.retentionRuns.Load(),
		ProcessingErrors:    e.processingErrors.Load(),
		LastCycleDurationMs: e.lastCycleMs.Load(),
	}
}

func marshalStringSlice(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}
