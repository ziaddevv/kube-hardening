package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// ErrSecretRejected guards against Kubernetes Secret objects entering PostgreSQL.
var ErrSecretRejected = errors.New("kubernetes Secret objects must not be stored in inventory")

// Repository manages the current Kubernetes resource inventory, change history,
// and historical Pod IP mappings in PostgreSQL.
type Repository struct {
	store  *postgres.Store
	logger *slog.Logger
}

// NewRepository constructs a PostgreSQL-backed resource inventory repository.
func NewRepository(store *postgres.Store, logger *slog.Logger) *Repository {
	if logger == nil {
		logger = slog.Default()
	}
	return &Repository{store: store, logger: logger}
}

type parsedResourceMeta struct {
	APIVersion      string
	Kind            string
	Namespace       string
	Name            string
	UID             string
	ResourceVersion string
	LabelsJSON      string
	OwnerRefsJSON   string
	PodIP           string
	NodeName        string
}

func extractResourceMeta(raw json.RawMessage, fallback models.ResourceEvent) (parsedResourceMeta, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return parsedResourceMeta{}, fmt.Errorf("parse resource json: %w", err)
	}

	meta := parsedResourceMeta{
		APIVersion:      fallback.APIVersion,
		Kind:            fallback.Kind,
		Namespace:       fallback.Namespace,
		Name:            fallback.Name,
		UID:             fallback.UID,
		ResourceVersion: fallback.ResourceVersion,
		LabelsJSON:      "{}",
		OwnerRefsJSON:   "[]",
	}

	if v, ok := obj["apiVersion"].(string); ok && v != "" {
		meta.APIVersion = v
	}
	if v, ok := obj["kind"].(string); ok && v != "" {
		meta.Kind = v
	}
	if strings.EqualFold(meta.Kind, "Secret") {
		return parsedResourceMeta{}, ErrSecretRejected
	}

	if md, ok := obj["metadata"].(map[string]any); ok {
		if v, ok := md["namespace"].(string); ok && v != "" {
			meta.Namespace = v
		}
		if v, ok := md["name"].(string); ok && v != "" {
			meta.Name = v
		}
		if v, ok := md["uid"].(string); ok && v != "" {
			meta.UID = v
		}
		if v, ok := md["resourceVersion"].(string); ok && v != "" {
			meta.ResourceVersion = v
		}
		if labels, ok := md["labels"].(map[string]any); ok && len(labels) > 0 {
			if b, err := json.Marshal(labels); err == nil {
				meta.LabelsJSON = string(b)
			}
		}
		if owners, ok := md["ownerReferences"].([]any); ok && len(owners) > 0 {
			if b, err := json.Marshal(owners); err == nil {
				meta.OwnerRefsJSON = string(b)
			}
		}
	}

	if spec, ok := obj["spec"].(map[string]any); ok {
		if v, ok := spec["nodeName"].(string); ok && v != "" {
			meta.NodeName = v
		}
	}
	if status, ok := obj["status"].(map[string]any); ok {
		if v, ok := status["podIP"].(string); ok && v != "" {
			meta.PodIP = v
		}
	}

	if meta.UID == "" {
		// Fall back to deterministic synthetic key only if a test object lacks UID.
		meta.UID = fmt.Sprintf("nouid:%s:%s:%s", meta.Kind, meta.Namespace, meta.Name)
	}
	return meta, nil
}

// ApplyEvent persists a single SNAPSHOT, ADDED, MODIFIED, or DELETED event inside
// a transaction while preventing stale overwrites without numeric RV assumptions.
func (r *Repository) ApplyEvent(ctx context.Context, evt models.ResourceEvent) error {
	if strings.EqualFold(evt.Kind, "Secret") {
		return ErrSecretRejected
	}
	tx, err := r.store.Pool().Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin inventory event tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := r.applyEventTx(ctx, tx, evt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) applyEventTx(ctx context.Context, tx pgx.Tx, evt models.ResourceEvent) error {
	meta, err := extractResourceMeta(evt.Resource, evt)
	if err != nil {
		return err
	}

	collectedAt := evt.CollectedAt.UTC()
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	}

	// Inspect current row if present so we avoid stale overwrites and duplicate history.
	var (
		exists         bool
		curRV          string
		curLastUpdated time.Time
		curDeletedAt   *time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT resource_version, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND uid = $2
	`, evt.ClusterID, meta.UID).Scan(&curRV, &curLastUpdated, &curDeletedAt)
	if err == nil {
		exists = true
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("query existing resource %s/%s: %w", meta.Kind, meta.UID, err)
	}

	isDelete := evt.EventType == models.ResourceEventDeleted
	isSnapshot := evt.EventType == models.ResourceEventSnapshot

	if exists {
		// Never resurrect a UID that was already deleted, and never overwrite newer
		// live watch state with an older timestamped event.
		if curDeletedAt != nil && !isDelete {
			return nil
		}
		if collectedAt.Before(curLastUpdated) && !isDelete {
			return nil
		}
		if isDelete {
			_, err = tx.Exec(ctx, `
				UPDATE resources
				SET resource_version = $3,
				    labels = $4::jsonb,
				    owner_references = $5::jsonb,
				    resource_json = $6::jsonb,
				    pod_ip = CASE WHEN $7 <> '' THEN $7 ELSE pod_ip END,
				    node_name = CASE WHEN $8 <> '' THEN $8 ELSE node_name END,
				    last_updated_at = GREATEST(last_updated_at, $9),
				    deleted_at = COALESCE(deleted_at, $9)
				WHERE cluster_id = $1 AND uid = $2
			`, evt.ClusterID, meta.UID, meta.ResourceVersion, meta.LabelsJSON, meta.OwnerRefsJSON,
				string(evt.Resource), meta.PodIP, meta.NodeName, collectedAt)
			if err != nil {
				return fmt.Errorf("mark resource deleted: %w", err)
			}
		} else {
			_, err = tx.Exec(ctx, `
				UPDATE resources
				SET api_version = $3,
				    kind = $4,
				    namespace = $5,
				    name = $6,
				    resource_version = $7,
				    labels = $8::jsonb,
				    owner_references = $9::jsonb,
				    resource_json = $10::jsonb,
				    pod_ip = CASE WHEN $11 <> '' THEN $11 ELSE pod_ip END,
				    node_name = CASE WHEN $12 <> '' THEN $12 ELSE node_name END,
				    last_updated_at = GREATEST(last_updated_at, $13)
				WHERE cluster_id = $1 AND uid = $2
			`, evt.ClusterID, meta.UID, meta.APIVersion, meta.Kind, meta.Namespace, meta.Name,
				meta.ResourceVersion, meta.LabelsJSON, meta.OwnerRefsJSON, string(evt.Resource),
				meta.PodIP, meta.NodeName, collectedAt)
			if err != nil {
				return fmt.Errorf("update resource: %w", err)
			}
		}
	} else {
		var deletedAt *time.Time
		if isDelete {
			t := collectedAt
			deletedAt = &t
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO resources (
				cluster_id, uid, api_version, kind, namespace, name, resource_version,
				labels, owner_references, resource_json, pod_ip, node_name,
				first_seen_at, last_updated_at, deleted_at
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7,
				$8::jsonb, $9::jsonb, $10::jsonb, $11, $12,
				$13, $13, $14
			)
			ON CONFLICT (cluster_id, uid) DO UPDATE
			SET api_version = EXCLUDED.api_version,
			    kind = EXCLUDED.kind,
			    namespace = EXCLUDED.namespace,
			    name = EXCLUDED.name,
			    resource_version = CASE WHEN EXCLUDED.last_updated_at >= resources.last_updated_at THEN EXCLUDED.resource_version ELSE resources.resource_version END,
			    labels = CASE WHEN EXCLUDED.last_updated_at >= resources.last_updated_at THEN EXCLUDED.labels ELSE resources.labels END,
			    owner_references = CASE WHEN EXCLUDED.last_updated_at >= resources.last_updated_at THEN EXCLUDED.owner_references ELSE resources.owner_references END,
			    resource_json = CASE WHEN EXCLUDED.last_updated_at >= resources.last_updated_at THEN EXCLUDED.resource_json ELSE resources.resource_json END,
			    pod_ip = CASE WHEN EXCLUDED.pod_ip <> '' THEN EXCLUDED.pod_ip ELSE resources.pod_ip END,
			    node_name = CASE WHEN EXCLUDED.node_name <> '' THEN EXCLUDED.node_name ELSE resources.node_name END,
			    last_updated_at = GREATEST(resources.last_updated_at, EXCLUDED.last_updated_at),
			    deleted_at = COALESCE(resources.deleted_at, EXCLUDED.deleted_at)
		`, evt.ClusterID, meta.UID, meta.APIVersion, meta.Kind, meta.Namespace, meta.Name,
			meta.ResourceVersion, meta.LabelsJSON, meta.OwnerRefsJSON, string(evt.Resource),
			meta.PodIP, meta.NodeName, collectedAt, deletedAt)
		if err != nil {
			return fmt.Errorf("insert resource: %w", err)
		}
	}

	// Propagate controller/pod deletions to the logical workloads table so deleted_at stays accurate.
	if isDelete {
		_, _ = tx.Exec(ctx, `
			UPDATE workloads
			SET deleted_at = COALESCE(deleted_at, $3),
			    last_seen_at = GREATEST(last_seen_at, $3)
			WHERE cluster_id = $1 AND controller_uid = $2
		`, evt.ClusterID, meta.UID, collectedAt)
	}

	// Track historical Pod IP intervals for observation-time attribution.
	if meta.Kind == "Pod" && meta.PodIP != "" {
		if err := upsertPodIPHistoryTx(ctx, tx, evt.ClusterID, meta, collectedAt, isDelete); err != nil {
			return err
		}
	} else if meta.Kind == "Pod" && isDelete {
		_, err = tx.Exec(ctx, `
			UPDATE pod_ip_history
			SET deleted_at = COALESCE(deleted_at, $3),
			    last_seen_at = GREATEST(last_seen_at, $3)
			WHERE cluster_id = $1 AND pod_uid = $2
		`, evt.ClusterID, meta.UID, collectedAt)
		if err != nil {
			return fmt.Errorf("mark pod_ip_history deleted: %w", err)
		}
	}

	// Deduplicate resource_history: skip redundant snapshots or identical RV+event_type.
	shouldRecordHistory := true
	if exists {
		if isSnapshot && curRV == meta.ResourceVersion && curDeletedAt == nil {
			shouldRecordHistory = false
		} else if !isDelete && curRV == meta.ResourceVersion && evt.EventType == models.ResourceEventModified {
			shouldRecordHistory = false
		} else if isDelete && curDeletedAt != nil {
			shouldRecordHistory = false
		}
	}

	if shouldRecordHistory {
		// Also double-check latest history row so repeated restarts don't flood resource_history.
		var lastHistRV, lastHistType string
		histErr := tx.QueryRow(ctx, `
			SELECT resource_version, event_type
			FROM resource_history
			WHERE cluster_id = $1 AND uid = $2
			ORDER BY id DESC
			LIMIT 1
		`, evt.ClusterID, meta.UID).Scan(&lastHistRV, &lastHistType)
		if histErr == nil {
			if lastHistRV == meta.ResourceVersion && (lastHistType == evt.EventType || (isSnapshot && lastHistType != models.ResourceEventDeleted)) {
				shouldRecordHistory = false
			}
		} else if !errors.Is(histErr, pgx.ErrNoRows) {
			return fmt.Errorf("check latest resource_history: %w", histErr)
		}
	}

	if shouldRecordHistory {
		_, err = tx.Exec(ctx, `
			INSERT INTO resource_history (
				cluster_id, uid, event_type, api_version, kind, namespace, name,
				resource_version, resource_json, collected_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10)
		`, evt.ClusterID, meta.UID, evt.EventType, meta.APIVersion, meta.Kind, meta.Namespace,
			meta.Name, meta.ResourceVersion, string(evt.Resource), collectedAt)
		if err != nil {
			return fmt.Errorf("insert resource_history: %w", err)
		}
	}

	return nil
}

func upsertPodIPHistoryTx(ctx context.Context, tx pgx.Tx, clusterID string, meta parsedResourceMeta, observedAt time.Time, isDelete bool) error {
	var deletedAt *time.Time
	if isDelete {
		t := observedAt
		deletedAt = &t
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO pod_ip_history (
			cluster_id, pod_uid, namespace, pod_name, pod_ip, first_seen_at, last_seen_at, deleted_at
		) VALUES ($1, $2, $3, $4, $5, $6, $6, $7)
		ON CONFLICT (cluster_id, pod_uid, pod_ip) DO UPDATE
		SET last_seen_at = GREATEST(pod_ip_history.last_seen_at, EXCLUDED.last_seen_at),
		    deleted_at = COALESCE(pod_ip_history.deleted_at, EXCLUDED.deleted_at)
	`, clusterID, meta.UID, meta.Namespace, meta.Name, meta.PodIP, observedAt, deletedAt)
	if err != nil {
		return fmt.Errorf("upsert pod_ip_history: %w", err)
	}
	return nil
}

// ApplySnapshot reconciles a complete synchronized ResourceSnapshot against
// PostgreSQL. Partial or unsynced snapshots NEVER delete previously known records.
func (r *Repository) ApplySnapshot(ctx context.Context, snap models.ResourceSnapshot) error {
	if !snap.Synced {
		_ = r.store.RecordHealth(ctx, postgres.HealthRecord{
			ClusterID: snap.ClusterID,
			Component: "k8s-inventory",
			EventType: "k8s_sync_incomplete",
			Severity:  "warn",
			Message:   "Refused to reconcile inventory from unsynced ResourceSnapshot",
			Details: map[string]any{
				"discovered_resources": snap.DiscoveredResources,
			},
		})
		return nil
	}

	capturedAt := snap.CapturedAt.UTC()
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	}

	tx, err := r.store.Pool().Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	seenUIDs := make(map[string]struct{})
	coveredKinds := make(map[string]struct{})

	for resourceKey, items := range snap.Items {
		if kind := resourceKeyToKind(resourceKey); kind != "" {
			coveredKinds[kind] = struct{}{}
		}
		for _, raw := range items {
			evt := models.ResourceEvent{
				SchemaVersion: models.SchemaVersion,
				ClusterID:     snap.ClusterID,
				CollectedAt:   capturedAt,
				EventType:     models.ResourceEventSnapshot,
				Resource:      raw,
			}
			meta, extractErr := extractResourceMeta(raw, evt)
			if extractErr != nil {
				if errors.Is(extractErr, ErrSecretRejected) {
					continue
				}
				return extractErr
			}
			evt.APIVersion = meta.APIVersion
			evt.Kind = meta.Kind
			evt.Namespace = meta.Namespace
			evt.Name = meta.Name
			evt.UID = meta.UID
			evt.ResourceVersion = meta.ResourceVersion

			if err := r.applyEventTx(ctx, tx, evt); err != nil {
				return err
			}
			seenUIDs[meta.UID] = struct{}{}
			coveredKinds[meta.Kind] = struct{}{}
		}
	}

	for _, key := range snap.DiscoveredResources {
		if kind := resourceKeyToKind(key); kind != "" {
			coveredKinds[kind] = struct{}{}
		}
	}

	// Reconcile deletions ONLY for resource kinds covered by this complete snapshot
	// and ONLY for records whose last_updated_at is older than snap.CapturedAt.
	if len(coveredKinds) > 0 {
		kindsSlice := make([]string, 0, len(coveredKinds))
		for k := range coveredKinds {
			kindsSlice = append(kindsSlice, k)
		}
		seenSlice := make([]string, 0, len(seenUIDs))
		for u := range seenUIDs {
			seenSlice = append(seenSlice, u)
		}

		rows, err := tx.Query(ctx, `
			UPDATE resources
			SET deleted_at = $3,
			    last_updated_at = GREATEST(last_updated_at, $3)
			WHERE cluster_id = $1
			  AND deleted_at IS NULL
			  AND kind = ANY($2)
			  AND last_updated_at < $3
			  AND NOT (uid = ANY($4))
			RETURNING uid, api_version, kind, namespace, name, resource_version, resource_json
		`, snap.ClusterID, kindsSlice, capturedAt, seenSlice)
		if err != nil {
			return fmt.Errorf("reconcile deleted resources during snapshot: %w", err)
		}
		type goneRes struct {
			uid, apiVersion, kind, ns, name, rv string
			raw                                 []byte
		}
		var gone []goneRes
		for rows.Next() {
			var g goneRes
			if err := rows.Scan(&g.uid, &g.apiVersion, &g.kind, &g.ns, &g.name, &g.rv, &g.raw); err != nil {
				rows.Close()
				return fmt.Errorf("scan reconciled deleted resource: %w", err)
			}
			gone = append(gone, g)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		for _, g := range gone {
			_, err = tx.Exec(ctx, `
				INSERT INTO resource_history (
					cluster_id, uid, event_type, api_version, kind, namespace, name,
					resource_version, resource_json, collected_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10)
			`, snap.ClusterID, g.uid, models.ResourceEventDeleted, g.apiVersion, g.kind, g.ns, g.name, g.rv, string(g.raw), capturedAt)
			if err != nil {
				return fmt.Errorf("record reconciled deletion history: %w", err)
			}
			if g.kind == "Pod" {
				_, _ = tx.Exec(ctx, `
					UPDATE pod_ip_history
					SET deleted_at = COALESCE(deleted_at, $3), last_seen_at = GREATEST(last_seen_at, $3)
					WHERE cluster_id = $1 AND pod_uid = $2
				`, snap.ClusterID, g.uid, capturedAt)
			}
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit snapshot tx: %w", err)
	}

	_ = r.store.RecordHealth(ctx, postgres.HealthRecord{
		ClusterID: snap.ClusterID,
		Component: "k8s-inventory",
		EventType: "k8s_sync_complete",
		Severity:  "info",
		Count:     int64(len(seenUIDs)),
		Message:   "Synchronized Kubernetes resource snapshot committed to PostgreSQL",
		Details: map[string]any{
			"discovered_resources":  snap.DiscoveredResources,
			"skipped_optional_crds": snap.SkippedOptionalCRDs,
			"resource_counts":       snap.ResourceCounts,
		},
		RecordedAt: capturedAt,
	})
	return nil
}

func resourceKeyToKind(key string) string {
	switch key {
	case "v1/namespaces":
		return "Namespace"
	case "v1/nodes":
		return "Node"
	case "v1/pods":
		return "Pod"
	case "v1/services":
		return "Service"
	case "v1/serviceaccounts":
		return "ServiceAccount"
	case "v1/configmaps":
		return "ConfigMap"
	case "apps/v1/deployments":
		return "Deployment"
	case "apps/v1/replicasets":
		return "ReplicaSet"
	case "apps/v1/statefulsets":
		return "StatefulSet"
	case "apps/v1/daemonsets":
		return "DaemonSet"
	case "batch/v1/jobs":
		return "Job"
	case "batch/v1/cronjobs":
		return "CronJob"
	case "discovery.k8s.io/v1/endpointslices":
		return "EndpointSlice"
	case "networking.k8s.io/v1/networkpolicies":
		return "NetworkPolicy"
	case "cilium.io/v2/ciliumnetworkpolicies":
		return "CiliumNetworkPolicy"
	case "cilium.io/v2/ciliumclusterwidenetworkpolicies":
		return "CiliumClusterwideNetworkPolicy"
	case "cilium.io/v2/ciliumendpoints":
		return "CiliumEndpoint"
	default:
		return ""
	}
}
