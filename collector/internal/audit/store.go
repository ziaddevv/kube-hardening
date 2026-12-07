package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// Repository manages PostgreSQL persistence, checkpoints, incremental normalization,
// permission aggregation, ServiceAccount-to-workload mapping, and bounded retention.
type Repository struct {
	store  *postgres.Store
	logger *slog.Logger
}

// NewRepository constructs a PostgreSQL-backed audit repository.
func NewRepository(store *postgres.Store, logger *slog.Logger) *Repository {
	if logger == nil {
		logger = slog.Default()
	}
	return &Repository{store: store, logger: logger}
}

// InsertRawBatch writes a batch of sanitized RawAuditRecords idempotently into audit_events.
func (r *Repository) InsertRawBatch(ctx context.Context, records []RawAuditRecord) (int64, error) {
	if len(records) == 0 {
		return 0, nil
	}
	batch := &pgx.Batch{}
	for _, rec := range records {
		batch.Queue(`
			INSERT INTO audit_events (cluster_id, audit_id, stage, observed_at, collected_at, username, original_event)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
			ON CONFLICT (cluster_id, audit_id, stage) DO NOTHING
		`, rec.ClusterID, rec.AuditID, rec.Stage, rec.ObservedAt.UTC(), rec.CollectedAt.UTC(), rec.Username, string(rec.OriginalEvent))
	}
	br := r.store.Pool().SendBatch(ctx, batch)
	defer br.Close()

	var inserted int64
	for range records {
		ct, err := br.Exec()
		if err != nil {
			return inserted, fmt.Errorf("insert audit_events batch: %w", err)
		}
		inserted += ct.RowsAffected()
	}
	return inserted, nil
}

// LoadCheckpoint retrieves the last saved file checkpoint for (clusterID, sourcePath).
func (r *Repository) LoadCheckpoint(ctx context.Context, clusterID, sourcePath string) (Checkpoint, bool, error) {
	var cp Checkpoint
	var lastObs *time.Time
	err := r.store.Pool().QueryRow(ctx, `
		SELECT cluster_id, source_path, inode, byte_offset, last_observed_at
		FROM audit_checkpoints
		WHERE cluster_id = $1 AND source_path = $2
	`, clusterID, sourcePath).Scan(&cp.ClusterID, &cp.SourcePath, &cp.Inode, &cp.ByteOffset, &lastObs)
	if err != nil {
		if err == pgx.ErrNoRows {
			return Checkpoint{ClusterID: clusterID, SourcePath: sourcePath}, false, nil
		}
		return Checkpoint{}, false, err
	}
	if lastObs != nil {
		cp.LastObservedAt = lastObs.UTC()
	}
	return cp, true, nil
}

// SaveCheckpoint persists the tailer's inode and byte offset for restart recovery.
func (r *Repository) SaveCheckpoint(ctx context.Context, cp Checkpoint) error {
	var lastObs any
	if !cp.LastObservedAt.IsZero() {
		lastObs = cp.LastObservedAt.UTC()
	}
	_, err := r.store.Pool().Exec(ctx, `
		INSERT INTO audit_checkpoints (cluster_id, source_path, inode, byte_offset, last_observed_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		ON CONFLICT (cluster_id, source_path) DO UPDATE SET
			inode = EXCLUDED.inode,
			byte_offset = EXCLUDED.byte_offset,
			last_observed_at = COALESCE(EXCLUDED.last_observed_at, audit_checkpoints.last_observed_at),
			updated_at = NOW()
	`, cp.ClusterID, cp.SourcePath, cp.Inode, cp.ByteOffset, lastObs)
	return err
}

// NormalizeBatch incrementally normalizes up to limit unnormalized audit_events rows,
// deduplicating multiple audit stages of the same audit_id so ResponseComplete supersedes
// ResponseStarted without double-counting in aggregated_audit_permissions.
func (r *Repository) NormalizeBatch(ctx context.Context, clusterID string, limit int) (int, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := r.store.Pool().Query(ctx, `
		SELECT id, audit_id, stage, observed_at, collected_at, username, original_event
		FROM audit_events
		WHERE cluster_id = $1 AND normalized_at IS NULL
		ORDER BY id ASC
		LIMIT $2
	`, clusterID, limit)
	if err != nil {
		return 0, fmt.Errorf("query unnormalized audit_events: %w", err)
	}
	defer rows.Close()

	type rawRow struct {
		id  int64
		rec RawAuditRecord
	}
	var pending []rawRow
	for rows.Next() {
		var rr rawRow
		rr.rec.ClusterID = clusterID
		var rawBytes []byte
		if err := rows.Scan(&rr.id, &rr.rec.AuditID, &rr.rec.Stage, &rr.rec.ObservedAt, &rr.rec.CollectedAt, &rr.rec.Username, &rawBytes); err != nil {
			return 0, fmt.Errorf("scan audit_events: %w", err)
		}
		rr.rec.OriginalEvent = rawBytes
		pending = append(pending, rr)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(pending) == 0 {
		return 0, nil
	}

	tx, err := r.store.Pool().Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	now := time.Now().UTC()
	processed := 0
	for _, rr := range pending {
		norm, normErr := Normalize(rr.id, rr.rec)
		if normErr != nil {
			r.logger.Warn("skipping malformed raw audit event", "id", rr.id, "error", normErr)
			if _, err := tx.Exec(ctx, `UPDATE audit_events SET normalized_at = $1 WHERE id = $2`, now, rr.id); err != nil {
				return processed, err
			}
			continue
		}

		// Upsert by (cluster_id, audit_id):
		// - If ResponseStarted already exists and ResponseComplete arrives, update metadata/status/stage
		//   while preserving aggregated_at if already aggregated so the request is never double-counted.
		_, err := tx.Exec(ctx, `
			INSERT INTO normalized_audit_events (
				audit_event_id, cluster_id, audit_id, stage,
				principal_type, principal_name, impersonated_user,
				service_account_namespace, service_account_name,
				is_non_resource, non_resource_url,
				api_group, resource, subresource, resource_name, verb, target_namespace,
				authorization_decision, authorization_reason, response_code, observed_at
			) VALUES (
				$1, $2, $3, $4,
				$5, $6, $7,
				$8, $9,
				$10, $11,
				$12, $13, $14, $15, $16, $17,
				$18, $19, $20, $21
			)
			ON CONFLICT (cluster_id, audit_id) DO UPDATE SET
				audit_event_id = CASE
					WHEN normalized_audit_events.stage <> 'ResponseComplete' OR EXCLUDED.stage = 'ResponseComplete'
					THEN EXCLUDED.audit_event_id
					ELSE normalized_audit_events.audit_event_id
				END,
				stage = CASE
					WHEN normalized_audit_events.stage <> 'ResponseComplete' OR EXCLUDED.stage = 'ResponseComplete'
					THEN EXCLUDED.stage
					ELSE normalized_audit_events.stage
				END,
				authorization_decision = CASE
					WHEN normalized_audit_events.stage <> 'ResponseComplete' OR EXCLUDED.stage = 'ResponseComplete'
					THEN EXCLUDED.authorization_decision
					ELSE normalized_audit_events.authorization_decision
				END,
				authorization_reason = CASE
					WHEN normalized_audit_events.stage <> 'ResponseComplete' OR EXCLUDED.stage = 'ResponseComplete'
					THEN EXCLUDED.authorization_reason
					ELSE normalized_audit_events.authorization_reason
				END,
				response_code = CASE
					WHEN normalized_audit_events.stage <> 'ResponseComplete' OR EXCLUDED.stage = 'ResponseComplete'
					THEN EXCLUDED.response_code
					ELSE normalized_audit_events.response_code
				END
		`,
			norm.AuditEventID, norm.ClusterID, norm.AuditID, norm.Stage,
			norm.PrincipalType, norm.PrincipalName, norm.ImpersonatedUser,
			norm.ServiceAccountNamespace, norm.ServiceAccountName,
			norm.IsNonResource, norm.NonResourceURL,
			norm.APIGroup, norm.Resource, norm.Subresource, norm.ResourceName, norm.Verb, norm.TargetNamespace,
			norm.AuthorizationDecision, norm.AuthorizationReason, norm.ResponseCode, norm.ObservedAt,
		)
		if err != nil {
			return processed, fmt.Errorf("upsert normalized_audit_events: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE audit_events SET normalized_at = $1 WHERE id = $2`, now, rr.id); err != nil {
			return processed, err
		}
		processed++
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return processed, nil
}

// AggregateBatch aggregates unaggregated normalized_audit_events into 5-minute buckets
// preserving complete permission tuples (never cross-merging unrelated fields).
func (r *Repository) AggregateBatch(ctx context.Context, clusterID string, limit int) (int, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := r.store.Pool().Query(ctx, `
		SELECT
			id, principal_type, principal_name,
			service_account_namespace, service_account_name,
			is_non_resource, non_resource_url,
			api_group, resource, subresource, resource_name, verb, target_namespace,
			authorization_decision, observed_at
		FROM normalized_audit_events
		WHERE cluster_id = $1 AND aggregated_at IS NULL
		ORDER BY id ASC
		LIMIT $2
	`, clusterID, limit)
	if err != nil {
		return 0, fmt.Errorf("query unaggregated normalized_audit_events: %w", err)
	}
	defer rows.Close()

	type aggKey struct {
		windowStart   time.Time
		principalID   string
		principalType string
		saNS          string
		saName        string
		isNonRes      bool
		nonResURL     string
		apiGroup      string
		resource      string
		subresource   string
		resourceName  string
		verb          string
		targetNS      string
	}
	type aggCounts struct {
		authorized int64
		denied     int64
		authFailed int64
		apiError   int64
		unknown    int64
		firstSeen  time.Time
		lastSeen   time.Time
	}

	buckets := make(map[aggKey]*aggCounts)
	var ids []int64

	for rows.Next() {
		var (
			id       int64
			pType    string
			pName    string
			saNS     string
			saName   string
			isNonRes bool
			nonRes   string
			apiGroup string
			res      string
			subres   string
			resName  string
			verb     string
			targetNS string
			decision string
			obsAt    time.Time
		)
		if err := rows.Scan(
			&id, &pType, &pName,
			&saNS, &saName,
			&isNonRes, &nonRes,
			&apiGroup, &res, &subres, &resName, &verb, &targetNS,
			&decision, &obsAt,
		); err != nil {
			return 0, err
		}
		ids = append(ids, id)

		obsUTC := obsAt.UTC()
		winStart := obsUTC.Truncate(5 * time.Minute)
		key := aggKey{
			windowStart:   winStart,
			principalID:   pName,
			principalType: pType,
			saNS:          saNS,
			saName:        saName,
			isNonRes:      isNonRes,
			nonResURL:     nonRes,
			apiGroup:      apiGroup,
			resource:      res,
			subresource:   subres,
			resourceName:  resName,
			verb:          verb,
			targetNS:      targetNS,
		}
		c := buckets[key]
		if c == nil {
			c = &aggCounts{firstSeen: obsUTC, lastSeen: obsUTC}
			buckets[key] = c
		}
		if obsUTC.Before(c.firstSeen) {
			c.firstSeen = obsUTC
		}
		if obsUTC.After(c.lastSeen) {
			c.lastSeen = obsUTC
		}
		switch decision {
		case DecisionAllowed:
			c.authorized++
		case DecisionDenied:
			c.denied++
		case DecisionAuthFailed:
			c.authFailed++
		case DecisionAPIError:
			c.apiError++
		default:
			c.unknown++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	tx, err := r.store.Pool().Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	for key, c := range buckets {
		winEnd := key.windowStart.Add(5 * time.Minute)
		_, err := tx.Exec(ctx, `
			INSERT INTO aggregated_audit_permissions (
				cluster_id, window_start, window_end,
				principal_id, principal_type, service_account_namespace, service_account_name,
				is_non_resource, non_resource_url,
				api_group, resource, subresource, resource_name, verb, target_namespace,
				authorized_count, denied_count, auth_failed_count, api_error_count, unknown_count,
				first_seen_at, last_seen_at
			) VALUES (
				$1, $2, $3,
				$4, $5, $6, $7,
				$8, $9,
				$10, $11, $12, $13, $14, $15,
				$16, $17, $18, $19, $20,
				$21, $22
			)
			ON CONFLICT (
				cluster_id, window_start, principal_id,
				is_non_resource, non_resource_url,
				api_group, resource, subresource, resource_name, verb, target_namespace
			) DO UPDATE SET
				authorized_count = aggregated_audit_permissions.authorized_count + EXCLUDED.authorized_count,
				denied_count = aggregated_audit_permissions.denied_count + EXCLUDED.denied_count,
				auth_failed_count = aggregated_audit_permissions.auth_failed_count + EXCLUDED.auth_failed_count,
				api_error_count = aggregated_audit_permissions.api_error_count + EXCLUDED.api_error_count,
				unknown_count = aggregated_audit_permissions.unknown_count + EXCLUDED.unknown_count,
				first_seen_at = LEAST(aggregated_audit_permissions.first_seen_at, EXCLUDED.first_seen_at),
				last_seen_at = GREATEST(aggregated_audit_permissions.last_seen_at, EXCLUDED.last_seen_at)
		`,
			clusterID, key.windowStart, winEnd,
			key.principalID, key.principalType, key.saNS, key.saName,
			key.isNonRes, key.nonResURL,
			key.apiGroup, key.resource, key.subresource, key.resourceName, key.verb, key.targetNS,
			c.authorized, c.denied, c.authFailed, c.apiError, c.unknown,
			c.firstSeen, c.lastSeen,
		)
		if err != nil {
			return 0, fmt.Errorf("upsert aggregated_audit_permissions: %w", err)
		}
	}

	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE normalized_audit_events SET aggregated_at = $1 WHERE id = ANY($2)`, now, ids); err != nil {
		return 0, fmt.Errorf("mark normalized_audit_events aggregated: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(ids), nil
}

// SyncServiceAccountWorkloads resolves ServiceAccount <-> Workload relationships from
// controller/pod manifests in public.resources joined with public.workloads.
// Preserves shared ServiceAccount mappings across multiple workloads without collapsing ambiguity.
func (r *Repository) SyncServiceAccountWorkloads(ctx context.Context, clusterID string) (int, error) {
	// 1. Load active ServiceAccount UIDs by (namespace, name).
	saUIDs := make(map[string]string)
	saRows, err := r.store.Pool().Query(ctx, `
		SELECT namespace, name, uid
		FROM resources
		WHERE cluster_id = $1 AND kind = 'ServiceAccount' AND deleted_at IS NULL
	`, clusterID)
	if err != nil {
		return 0, fmt.Errorf("query serviceaccounts: %w", err)
	}
	for saRows.Next() {
		var ns, name, uid string
		if err := saRows.Scan(&ns, &name, &uid); err == nil {
			saUIDs[ns+"/"+name] = uid
		}
	}
	saRows.Close()

	// 2. Load workloads and their controller manifests from resources to extract spec.template.spec.serviceAccountName
	//    (or spec.serviceAccountName for standalone Pods, or spec.jobTemplate.spec.template.spec.serviceAccountName for CronJobs).
	wlRows, err := r.store.Pool().Query(ctx, `
		SELECT w.id, w.namespace, w.kind, w.name, w.deleted_at, COALESCE(r.resource_json, '{}'::jsonb)
		FROM workloads w
		LEFT JOIN resources r
			ON r.cluster_id = w.cluster_id
			AND r.uid = w.controller_uid
		WHERE w.cluster_id = $1
	`, clusterID)
	if err != nil {
		return 0, fmt.Errorf("query workloads for SA mapping: %w", err)
	}
	defer wlRows.Close()

	type mapping struct {
		saUID      string
		saNS       string
		saName     string
		workloadID int64
		wlKind     string
		wlName     string
		isDefault  bool
		deletedAt  *time.Time
	}
	var mappings []mapping

	for wlRows.Next() {
		var (
			wlID      int64
			ns        string
			kind      string
			name      string
			deletedAt *time.Time
			resJSON   []byte
		)
		if err := wlRows.Scan(&wlID, &ns, &kind, &name, &deletedAt, &resJSON); err != nil {
			return 0, err
		}
		if ns == "" {
			continue
		}
		saName := extractServiceAccountName(kind, resJSON)
		if saName == "" {
			saName = "default"
		}
		mappings = append(mappings, mapping{
			saUID:      saUIDs[ns+"/"+saName],
			saNS:       ns,
			saName:     saName,
			workloadID: wlID,
			wlKind:     kind,
			wlName:     name,
			isDefault:  saName == "default",
			deletedAt:  deletedAt,
		})
	}
	if err := wlRows.Err(); err != nil {
		return 0, err
	}
	if len(mappings) == 0 {
		return 0, nil
	}

	now := time.Now().UTC()
	for _, m := range mappings {
		_, err := r.store.Pool().Exec(ctx, `
			INSERT INTO service_account_workloads (
				cluster_id, service_account_uid, service_account_namespace, service_account_name,
				workload_id, workload_kind, workload_name, is_default_sa,
				first_seen_at, last_seen_at, deleted_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10)
			ON CONFLICT (cluster_id, service_account_namespace, service_account_name, workload_id) DO UPDATE SET
				service_account_uid = CASE WHEN EXCLUDED.service_account_uid <> '' THEN EXCLUDED.service_account_uid ELSE service_account_workloads.service_account_uid END,
				workload_kind = EXCLUDED.workload_kind,
				workload_name = EXCLUDED.workload_name,
				last_seen_at = EXCLUDED.last_seen_at,
				deleted_at = EXCLUDED.deleted_at
		`, clusterID, m.saUID, m.saNS, m.saName, m.workloadID, m.wlKind, m.wlName, m.isDefault, now, m.deletedAt)
		if err != nil {
			return 0, fmt.Errorf("upsert service_account_workloads: %w", err)
		}
	}
	return len(mappings), nil
}

// PruneRetention applies bounded retention to audit tables so audit ingestion cannot
// exhaust the local 2 GiB PostgreSQL PVC.
func (r *Repository) PruneRetention(ctx context.Context, clusterID string, rawRet, normRet, aggRet time.Duration) error {
	now := time.Now().UTC()
	if rawRet > 0 {
		cutoff := now.Add(-rawRet)
		// Only prune raw rows that have been normalized.
		_, err := r.store.Pool().Exec(ctx, `
			DELETE FROM audit_events
			WHERE id IN (
				SELECT id FROM audit_events
				WHERE cluster_id = $1 AND normalized_at IS NOT NULL AND observed_at < $2
				LIMIT 10000
			)
		`, clusterID, cutoff)
		if err != nil {
			return fmt.Errorf("prune audit_events: %w", err)
		}
	}
	if normRet > 0 {
		cutoff := now.Add(-normRet)
		_, err := r.store.Pool().Exec(ctx, `
			DELETE FROM normalized_audit_events
			WHERE id IN (
				SELECT id FROM normalized_audit_events
				WHERE cluster_id = $1 AND aggregated_at IS NOT NULL AND observed_at < $2
				LIMIT 10000
			)
		`, clusterID, cutoff)
		if err != nil {
			return fmt.Errorf("prune normalized_audit_events: %w", err)
		}
	}
	if aggRet > 0 {
		cutoff := now.Add(-aggRet)
		_, err := r.store.Pool().Exec(ctx, `
			DELETE FROM aggregated_audit_permissions
			WHERE id IN (
				SELECT id FROM aggregated_audit_permissions
				WHERE cluster_id = $1 AND window_end < $2
				LIMIT 10000
			)
		`, clusterID, cutoff)
		if err != nil {
			return fmt.Errorf("prune aggregated_audit_permissions: %w", err)
		}
	}
	return nil
}

func extractServiceAccountName(kind string, raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	var podSpec map[string]any
	switch strings.ToLower(kind) {
	case "pod":
		podSpec, _ = doc["spec"].(map[string]any)
	case "cronjob":
		podSpec = lookupNestedMap(doc, "spec", "jobTemplate", "spec", "template", "spec")
	default:
		podSpec = lookupNestedMap(doc, "spec", "template", "spec")
	}
	if podSpec == nil {
		return ""
	}
	if sa, ok := podSpec["serviceAccountName"].(string); ok && strings.TrimSpace(sa) != "" {
		return strings.TrimSpace(sa)
	}
	if sa, ok := podSpec["serviceAccount"].(string); ok && strings.TrimSpace(sa) != "" {
		return strings.TrimSpace(sa)
	}
	return ""
}

func lookupNestedMap(root map[string]any, keys ...string) map[string]any {
	cur := root
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}
