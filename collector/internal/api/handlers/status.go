package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	apimodels "github.com/kube-hardening/collector/internal/api/models"
)

// HandleHealthz reports HTTP server liveness independently of database or collector status.
func (s *Server) HandleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC(),
	}, false)
}

// HandleReadyz verifies read-only PostgreSQL connectivity before receiving traffic.
func (s *Server) HandleReadyz(w http.ResponseWriter, r *http.Request) {
	pingCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(pingCtx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "PostgreSQL readiness check failed")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"status":   "ready",
		"database": "connected",
		"time":     time.Now().UTC(),
	}, false)
}

// HandleStatus returns rich operational telemetry distinguishing API availability
// from collector freshness, inventory synchronization, processing backlog, and storage capacity.
func (s *Server) HandleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clusterID := s.clusterIDParam(r)
	now := time.Now().UTC()

	resp := apimodels.SystemStatusResponse{
		CheckedAt:    now,
		ClusterID:    clusterID,
		APIAvailable: true,
		Collection:   apimodels.CollectionStatusDetail{Status: "unknown"},
		Inventory:    apimodels.InventoryStatusDetail{Status: "unsynced"},
		Processing:   apimodels.ProcessingStatusDetail{Status: "idle"},
		Storage: apimodels.StorageStatusDetail{
			Status:      "unknown",
			BudgetBytes: s.storageBudgetMB * 1024 * 1024,
			Tables:      []apimodels.TableStorageInfo{},
			Note:        "Measured via pg_database_size() against configured local PVC volume budget; host df inside kind local-path volumes reflects host disk rather than PVC quota.",
		},
		HealthCounters24h: aggregation.ANLCollectionHealth{
			TelemetryLimitations: aggregation.DefaultTelemetryLimitations(),
		},
	}

	pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	err := s.store.Ping(pingCtx)
	cancel()
	if err != nil {
		resp.DatabaseConnected = false
		writeJSON(w, r, http.StatusServiceUnavailable, resp, false)
		return
	}
	resp.DatabaseConnected = true

	// Confirm whether the connected DB role is strictly read-only (cannot insert into network_events).
	var canInsert bool
	if err := s.store.Pool().QueryRow(ctx, `SELECT has_table_privilege(current_user, 'network_events', 'INSERT')`).Scan(&canInsert); err == nil {
		resp.DatabaseReadOnly = !canInsert
	}

	// Collection freshness
	var lastObs, lastCollected *time.Time
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT MAX(observed_at), MAX(collected_at)
		FROM network_events
		WHERE cluster_id = $1 AND event_kind = 'flow'
	`, clusterID).Scan(&lastObs, &lastCollected)
	if lastObs != nil {
		t := lastObs.UTC()
		resp.Collection.LastObservedEventAt = &t
		ageSec := int64(now.Sub(t).Seconds())
		if ageSec < 0 {
			ageSec = 0
		}
		resp.Collection.SecondsSinceLastObs = &ageSec
		switch {
		case ageSec <= 120:
			resp.Collection.Status = "active"
		case ageSec <= 600:
			resp.Collection.Status = "stale"
		default:
			resp.Collection.Status = "disconnected"
		}
	}
	if lastCollected != nil {
		t := lastCollected.UTC()
		resp.Collection.LastCollectedAt = &t
	}

	// Inventory sync status
	var lastSync *time.Time
	var activeRes, activeWL int
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT
			(SELECT MAX(recorded_at) FROM collection_health WHERE cluster_id = $1 AND event_type = 'k8s_sync_complete'),
			(SELECT COUNT(*) FROM resources WHERE cluster_id = $1 AND deleted_at IS NULL),
			(SELECT COUNT(*) FROM workloads WHERE cluster_id = $1 AND deleted_at IS NULL)
	`, clusterID).Scan(&lastSync, &activeRes, &activeWL)
	resp.Inventory.ActiveResourceCount = activeRes
	resp.Inventory.ActiveWorkloadCount = activeWL
	if lastSync != nil {
		t := lastSync.UTC()
		resp.Inventory.LastSuccessfulSync = &t
		if now.Sub(t) <= 24*time.Hour && activeRes > 0 {
			resp.Inventory.Status = "synced"
		} else {
			resp.Inventory.Status = "stale"
		}
	} else if activeRes > 0 {
		resp.Inventory.Status = "synced"
	}

	// Processing backlog
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM network_events WHERE cluster_id = $1 AND event_kind = 'flow' AND normalized_at IS NULL),
			(SELECT COUNT(*) FROM normalized_flows WHERE cluster_id = $1 AND aggregated_at IS NULL),
			(SELECT COUNT(*) FROM normalized_flows WHERE cluster_id = $1 AND (src_identity_status = 'unresolved' OR dst_identity_status = 'unresolved'))
	`, clusterID).Scan(&resp.Processing.UnnormalizedRawFlows, &resp.Processing.UnaggregatedNormFlows, &resp.Processing.UnresolvedIdentities)

	switch {
	case resp.Processing.UnnormalizedRawFlows > 1000 || resp.Processing.UnaggregatedNormFlows > 1000:
		resp.Processing.Status = "backlog"
	case lastObs != nil:
		resp.Processing.Status = "healthy"
	default:
		resp.Processing.Status = "idle"
	}

	// Historical data coverage
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT
			(SELECT MIN(observed_at) FROM network_events WHERE cluster_id = $1 AND event_kind = 'flow'),
			(SELECT MIN(observed_at) FROM normalized_flows WHERE cluster_id = $1),
			(SELECT MIN(window_start) FROM communication_edges WHERE cluster_id = $1),
			GREATEST(
				(SELECT MAX(observed_at) FROM normalized_flows WHERE cluster_id = $1),
				(SELECT MAX(last_seen_at) FROM communication_edges WHERE cluster_id = $1)
			),
			(SELECT MIN(collected_at) FROM resource_history WHERE cluster_id = $1)
	`, clusterID).Scan(
		&resp.HistoricalCoverage.OldestRawEventAt,
		&resp.HistoricalCoverage.OldestNormalizedFlowAt,
		&resp.HistoricalCoverage.OldestAggregatedEdgeAt,
		&resp.HistoricalCoverage.NewestObservationAt,
		&resp.HistoricalCoverage.OldestResourceHistoryAt,
	)

	// Storage consumption & per-table breakdown
	var dbBytes int64
	var dbHuman string
	if err := s.store.Pool().QueryRow(ctx, `SELECT pg_database_size(current_database()), pg_size_pretty(pg_database_size(current_database()))`).Scan(&dbBytes, &dbHuman); err == nil {
		resp.Storage.DatabaseSizeBytes = dbBytes
		resp.Storage.DatabaseSizeHuman = dbHuman
		if resp.Storage.BudgetBytes > 0 {
			pct := (float64(dbBytes) / float64(resp.Storage.BudgetBytes)) * 100.0
			resp.Storage.UsagePct = pct
			switch {
			case pct >= float64(s.storageCritPct):
				resp.Storage.Status = "critical"
			case pct >= float64(s.storageWarnPct):
				resp.Storage.Status = "warning"
			default:
				resp.Storage.Status = "ok"
			}
		}
	}

	tblRows, tblErr := s.store.Pool().Query(ctx, `
		SELECT
			relname,
			pg_total_relation_size(relid),
			pg_size_pretty(pg_total_relation_size(relid)),
			GREATEST(n_live_tup, 0)
		FROM pg_stat_user_tables
		ORDER BY pg_total_relation_size(relid) DESC
	`)
	if tblErr == nil {
		for tblRows.Next() {
			var t apimodels.TableStorageInfo
			if tblRows.Scan(&t.TableName, &t.TotalBytes, &t.TotalSize, &t.RowCount) == nil {
				resp.Storage.Tables = append(resp.Storage.Tables, t)
			}
		}
		tblRows.Close()
	}

	// 24h collection health summary
	resp.HealthCounters24h = s.queryHealthSummary(ctx, clusterID, aggregation.ObservationWindow{
		Start: now.Add(-24 * time.Hour),
		End:   now,
	})

	// Phase 7B: Kubernetes audit collection & retention telemetry
	auditDetail := &apimodels.AuditStatusDetail{Status: "no_data"}
	var lastAuditObs *time.Time
	errAudit := s.store.Pool().QueryRow(ctx, `
		SELECT
			(SELECT MAX(observed_at) FROM audit_events WHERE cluster_id = $1),
			(SELECT COUNT(*) FROM audit_events WHERE cluster_id = $1 AND observed_at >= NOW() - INTERVAL '1 hour'),
			(SELECT COUNT(*) FROM audit_events WHERE cluster_id = $1 AND normalized_at IS NULL),
			(SELECT COUNT(*) FROM normalized_audit_events WHERE cluster_id = $1 AND aggregated_at IS NULL),
			(SELECT COALESCE(SUM(count), 0) FROM collection_health WHERE cluster_id = $1 AND event_type = 'audit_batch_dropped' AND recorded_at >= NOW() - INTERVAL '24 hours'),
			(SELECT MIN(observed_at) FROM audit_events WHERE cluster_id = $1),
			(SELECT MIN(observed_at) FROM normalized_audit_events WHERE cluster_id = $1),
			(SELECT MIN(window_start) FROM aggregated_audit_permissions WHERE cluster_id = $1)
	`, clusterID).Scan(
		&lastAuditObs,
		&auditDetail.AuditEventsLastHour,
		&auditDetail.UnnormalizedAuditEvents,
		&auditDetail.UnaggregatedAuditEvents,
		&auditDetail.AuditDropped24h,
		&auditDetail.OldestRawAuditAt,
		&auditDetail.OldestNormalizedAuditAt,
		&auditDetail.OldestAggregatedAuditAt,
	)
	if errAudit == nil {
		if lastAuditObs != nil {
			t := lastAuditObs.UTC()
			auditDetail.LastObservedAuditAt = &t
			age := int64(now.Sub(t).Seconds())
			if age < 0 {
				age = 0
			}
			auditDetail.SecondsSinceLastAudit = &age
			switch {
			case age <= 180:
				auditDetail.Status = "active"
			case age <= 900:
				auditDetail.Status = "stale"
			default:
				auditDetail.Status = "disconnected"
			}
		}
		resp.Audit = auditDetail
	}

	writeJSON(w, r, http.StatusOK, resp, false)
}
