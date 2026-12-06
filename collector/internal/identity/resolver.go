package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kube-hardening/collector/internal/normalization"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// OwnerRef mirrors Kubernetes metav1.OwnerReference for ownership chain traversal.
type OwnerRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller *bool  `json:"controller,omitempty"`
}

// ResourceRecord is the minimal inventory view needed for workload resolution.
type ResourceRecord struct {
	UID             string
	Kind            string
	Namespace       string
	Name            string
	Labels          map[string]string
	OwnerReferences []OwnerRef
	FirstSeenAt     time.Time
	LastUpdatedAt   time.Time
	DeletedAt       *time.Time
}

// PodIPMatch represents a historical Pod IP interval matching a flow timestamp.
type PodIPMatch struct {
	PodUID    string
	Namespace string
	PodName   string
	PodIP     string
}

// WorkloadRecord represents a persisted stable logical workload.
type WorkloadRecord struct {
	ID            int64
	ClusterID     string
	Namespace     string
	Kind          string
	Name          string
	ControllerUID string
	WorkloadKey   string
}

// LookupStore abstracts PostgreSQL inventory lookups so identity resolution is
// cleanly unit-testable without a database.
type LookupStore interface {
	FindPodByName(ctx context.Context, clusterID, namespace, podName string, observedAt time.Time) (*ResourceRecord, error)
	FindResourceByUID(ctx context.Context, clusterID, uid string) (*ResourceRecord, error)
	FindControllerByName(ctx context.Context, clusterID, namespace, kind, name string) (*ResourceRecord, error)
	FindPodsByIPAtTime(ctx context.Context, clusterID, podIP string, observedAt time.Time) ([]PodIPMatch, error)
	UpsertWorkload(ctx context.Context, clusterID, namespace, kind, name, controllerUID string, labels map[string]string, observedAt time.Time, deletedAt *time.Time) (int64, error)
}

// Resolver maps ephemeral Pod observations to stable logical Kubernetes workloads
// (Pod -> ReplicaSet -> Deployment, Pod -> StatefulSet, Pod -> DaemonSet,
// Pod -> Job -> CronJob, or standalone Pod) using observation-time history.
type Resolver struct {
	store LookupStore
}

// NewResolver creates a Resolver backed by the given LookupStore.
func NewResolver(store LookupStore) *Resolver {
	return &Resolver{store: store}
}

// ResolveFlow resolves both source and destination endpoints of a normalized flow.
func (r *Resolver) ResolveFlow(ctx context.Context, nf *normalization.NormalizedFlow) error {
	if err := r.resolveEndpoint(ctx, nf.ClusterID, nf.ObservedAt, &nf.Source); err != nil {
		return fmt.Errorf("resolve source endpoint: %w", err)
	}
	if err := r.resolveEndpoint(ctx, nf.ClusterID, nf.ObservedAt, &nf.Destination); err != nil {
		return fmt.Errorf("resolve destination endpoint: %w", err)
	}
	return nil
}

func (r *Resolver) resolveEndpoint(ctx context.Context, clusterID string, observedAt time.Time, ep *normalization.EndpointInfo) error {
	// External and node/host endpoints do not resolve to Kubernetes workloads.
	switch ep.EndpointType {
	case normalization.EndpointTypeExternalIP,
		normalization.EndpointTypeExternalDomain,
		normalization.EndpointTypeNodeHost:
		ep.IdentityStatus = normalization.IdentityStatusNotApplicable
		return nil
	}
	if ep.EndpointType == normalization.EndpointTypeK8sInfrastructure && ep.Namespace == "" && ep.PodName == "" {
		// Reserved infrastructure identity such as reserved:kube-apiserver.
		ep.IdentityStatus = normalization.IdentityStatusNotApplicable
		return nil
	}

	var pod *ResourceRecord
	var err error

	// 1. Direct Pod lookup by (namespace, pod_name) relevant to observation time.
	if ep.Namespace != "" && ep.PodName != "" {
		pod, err = r.store.FindPodByName(ctx, clusterID, ep.Namespace, ep.PodName, observedAt)
		if err != nil {
			return err
		}
	}

	// 2. Fallback to historical Pod IP lookup at observedAt when Pod metadata is missing.
	if pod == nil && ep.PodName == "" && ep.IP != "" && ep.HubbleWorkload == "" {
		matches, ipErr := r.store.FindPodsByIPAtTime(ctx, clusterID, ep.IP, observedAt)
		if ipErr != nil {
			return ipErr
		}
		if len(matches) > 1 {
			// Explicitly preserve ambiguity when overlapping Pod IP reuse occurred.
			ep.IdentityStatus = normalization.IdentityStatusAmbiguous
			ep.EndpointKey = fmt.Sprintf("ambiguous-ip:%s", ep.IP)
			return nil
		}
		if len(matches) == 1 {
			m := matches[0]
			ep.Namespace = m.Namespace
			ep.PodName = m.PodName
			ep.PodUID = m.PodUID
			pod, err = r.store.FindResourceByUID(ctx, clusterID, m.PodUID)
			if err != nil {
				return err
			}
		}
	}

	// 3. Walk Kubernetes ownerReferences chain if Pod was found in inventory.
	if pod != nil {
		ep.PodUID = pod.UID
		ep.Namespace = pod.Namespace
		ep.PodName = pod.Name

		topOwner, walkErr := r.walkOwners(ctx, clusterID, pod)
		if walkErr != nil {
			return walkErr
		}

		isInfra := normalization.IsInfrastructureNamespace(pod.Namespace)
		if topOwner.UID == pod.UID && topOwner.Kind == "Pod" {
			// Standalone Pod (no controller ownerReferences).
			if isInfra {
				ep.EndpointType = normalization.EndpointTypeK8sInfrastructure
			} else {
				ep.EndpointType = normalization.EndpointTypeStandalonePod
			}
			ep.WorkloadKind = "Pod"
			ep.WorkloadName = pod.Name
		} else {
			if isInfra {
				ep.EndpointType = normalization.EndpointTypeK8sInfrastructure
			} else {
				ep.EndpointType = normalization.EndpointTypeK8sWorkload
			}
			ep.WorkloadKind = topOwner.Kind
			ep.WorkloadName = topOwner.Name
		}

		wID, upsertErr := r.store.UpsertWorkload(
			ctx, clusterID, topOwner.Namespace, topOwner.Kind, topOwner.Name,
			topOwner.UID, topOwner.Labels, observedAt, topOwner.DeletedAt,
		)
		if upsertErr != nil {
			return upsertErr
		}
		ep.WorkloadID = &wID
		ep.IdentityStatus = normalization.IdentityStatusResolved
		ep.EndpointKey = normalization.BuildWorkloadKey(ep.EndpointType, topOwner.Namespace, topOwner.Kind, topOwner.Name)
		return nil
	}

	// 4. Fallback to Hubble-provided workload hint (cross-referenced against controller inventory).
	if ep.Namespace != "" && ep.HubbleWorkload != "" {
		kind := ep.HubbleWorkloadKnd
		if kind == "" {
			kind = "Workload"
		}
		if normalization.IsInfrastructureNamespace(ep.Namespace) {
			ep.EndpointType = normalization.EndpointTypeK8sInfrastructure
		} else {
			ep.EndpointType = normalization.EndpointTypeK8sWorkload
		}

		controllerUID := ""
		var labels map[string]string
		var deletedAt *time.Time
		if ctrl, ctrlErr := r.store.FindControllerByName(ctx, clusterID, ep.Namespace, kind, ep.HubbleWorkload); ctrlErr == nil && ctrl != nil {
			controllerUID = ctrl.UID
			labels = ctrl.Labels
			deletedAt = ctrl.DeletedAt
		}

		wID, upsertErr := r.store.UpsertWorkload(
			ctx, clusterID, ep.Namespace, kind, ep.HubbleWorkload,
			controllerUID, labels, observedAt, deletedAt,
		)
		if upsertErr != nil {
			return upsertErr
		}
		ep.WorkloadID = &wID
		ep.WorkloadKind = kind
		ep.WorkloadName = ep.HubbleWorkload
		ep.IdentityStatus = normalization.IdentityStatusResolved
		ep.EndpointKey = normalization.BuildWorkloadKey(ep.EndpointType, ep.Namespace, kind, ep.HubbleWorkload)
		return nil
	}

	// 5. Unresolved (e.g., network event arrived before Kubernetes metadata synced).
	ep.IdentityStatus = normalization.IdentityStatusUnresolved
	if ep.Namespace != "" && ep.PodName != "" {
		ep.EndpointKey = fmt.Sprintf("unresolved-pod:%s/%s", ep.Namespace, ep.PodName)
	} else {
		ep.EndpointType = normalization.EndpointTypeUnknown
		ep.EndpointKey = "unknown:" + ep.IP
	}
	return nil
}

// walkOwners resolves Pod -> ReplicaSet -> Deployment, Pod -> Job -> CronJob,
// Pod -> StatefulSet, Pod -> DaemonSet, up to 4 hops without looping.
func (r *Resolver) walkOwners(ctx context.Context, clusterID string, start *ResourceRecord) (*ResourceRecord, error) {
	current := start
	visited := map[string]bool{start.UID: true}

	for depth := 0; depth < 4; depth++ {
		ownerRef := selectPrimaryOwner(current.OwnerReferences)
		if ownerRef == nil {
			return current, nil
		}
		if ownerRef.UID != "" && visited[ownerRef.UID] {
			return current, nil
		}

		var parent *ResourceRecord
		var err error
		if ownerRef.UID != "" {
			parent, err = r.store.FindResourceByUID(ctx, clusterID, ownerRef.UID)
			if err != nil {
				return nil, err
			}
		}
		if parent == nil && ownerRef.Kind != "" && ownerRef.Name != "" {
			parent, err = r.store.FindControllerByName(ctx, clusterID, current.Namespace, ownerRef.Kind, ownerRef.Name)
			if err != nil {
				return nil, err
			}
		}
		if parent == nil {
			// Parent object is referenced in ownerReferences even if not yet synced
			// (e.g., a Job or Deployment referenced by a Pod); return its declared identity.
			return &ResourceRecord{
				UID:       ownerRef.UID,
				Kind:      ownerRef.Kind,
				Namespace: current.Namespace,
				Name:      ownerRef.Name,
				Labels:    current.Labels,
			}, nil
		}

		visited[parent.UID] = true
		current = parent
	}
	return current, nil
}

func selectPrimaryOwner(refs []OwnerRef) *OwnerRef {
	if len(refs) == 0 {
		return nil
	}
	for i := range refs {
		if refs[i].Controller != nil && *refs[i].Controller {
			return &refs[i]
		}
	}
	return &refs[0]
}

// PostgresLookup implements LookupStore against PostgreSQL.
type PostgresLookup struct {
	store *postgres.Store
}

// NewPostgresLookup creates a PostgreSQL-backed LookupStore.
func NewPostgresLookup(store *postgres.Store) *PostgresLookup {
	return &PostgresLookup{store: store}
}

func (p *PostgresLookup) FindPodByName(ctx context.Context, clusterID, namespace, podName string, observedAt time.Time) (*ResourceRecord, error) {
	// Prefer a Pod whose lifespan overlaps observedAt, breaking ties by closest last_updated_at.
	row := p.store.Pool().QueryRow(ctx, `
		SELECT uid, kind, namespace, name, labels, owner_references, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1
		  AND kind = 'Pod'
		  AND namespace = $2
		  AND name = $3
		ORDER BY
		  CASE
		    WHEN first_seen_at - interval '60 seconds' <= $4
		     AND (deleted_at IS NULL OR deleted_at + interval '60 seconds' >= $4)
		    THEN 0 ELSE 1
		  END,
		  ABS(EXTRACT(EPOCH FROM (last_updated_at - $4))) ASC
		LIMIT 1
	`, clusterID, namespace, podName, observedAt)
	return scanResourceRecord(row)
}

func (p *PostgresLookup) FindResourceByUID(ctx context.Context, clusterID, uid string) (*ResourceRecord, error) {
	row := p.store.Pool().QueryRow(ctx, `
		SELECT uid, kind, namespace, name, labels, owner_references, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND uid = $2
	`, clusterID, uid)
	return scanResourceRecord(row)
}

func (p *PostgresLookup) FindControllerByName(ctx context.Context, clusterID, namespace, kind, name string) (*ResourceRecord, error) {
	// Exclude Service so a Service is never confused with its backing workload.
	if strings.EqualFold(kind, "Service") {
		return nil, nil
	}
	row := p.store.Pool().QueryRow(ctx, `
		SELECT uid, kind, namespace, name, labels, owner_references, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1
		  AND namespace = $2
		  AND kind = $3
		  AND name = $4
		ORDER BY (deleted_at IS NULL) DESC, last_updated_at DESC
		LIMIT 1
	`, clusterID, namespace, kind, name)
	return scanResourceRecord(row)
}

func (p *PostgresLookup) FindPodsByIPAtTime(ctx context.Context, clusterID, podIP string, observedAt time.Time) ([]PodIPMatch, error) {
	rows, err := p.store.Pool().Query(ctx, `
		SELECT pod_uid, namespace, pod_name, pod_ip
		FROM pod_ip_history
		WHERE cluster_id = $1
		  AND pod_ip = $2
		  AND first_seen_at - interval '30 seconds' <= $3
		  AND COALESCE(deleted_at + interval '30 seconds', last_seen_at + interval '10 minutes') >= $3
	`, clusterID, podIP, observedAt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var matches []PodIPMatch
	for rows.Next() {
		var m PodIPMatch
		if err := rows.Scan(&m.PodUID, &m.Namespace, &m.PodName, &m.PodIP); err != nil {
			return nil, err
		}
		matches = append(matches, m)
	}
	return matches, rows.Err()
}

func (p *PostgresLookup) UpsertWorkload(
	ctx context.Context,
	clusterID, namespace, kind, name, controllerUID string,
	labels map[string]string,
	observedAt time.Time,
	deletedAt *time.Time,
) (int64, error) {
	labelsJSON := "{}"
	if len(labels) > 0 {
		if b, err := json.Marshal(labels); err == nil {
			labelsJSON = string(b)
		}
	}
	workloadKey := fmt.Sprintf("%s/%s/%s", namespace, kind, name)
	var id int64
	err := p.store.Pool().QueryRow(ctx, `
		INSERT INTO workloads (
			cluster_id, namespace, kind, name, controller_uid, workload_key,
			labels, first_seen_at, last_seen_at, deleted_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $8, $9)
		ON CONFLICT (cluster_id, namespace, kind, name, controller_uid) DO UPDATE
		SET labels = CASE WHEN EXCLUDED.labels <> '{}'::jsonb THEN EXCLUDED.labels ELSE workloads.labels END,
		    first_seen_at = LEAST(workloads.first_seen_at, EXCLUDED.first_seen_at),
		    last_seen_at = GREATEST(workloads.last_seen_at, EXCLUDED.last_seen_at),
		    deleted_at = COALESCE(EXCLUDED.deleted_at, workloads.deleted_at)
		RETURNING id
	`, clusterID, namespace, kind, name, controllerUID, workloadKey, labelsJSON, observedAt.UTC(), deletedAt).Scan(&id)
	return id, err
}

func scanResourceRecord(row pgx.Row) (*ResourceRecord, error) {
	var (
		rec       ResourceRecord
		labelsRaw []byte
		ownersRaw []byte
	)
	err := row.Scan(&rec.UID, &rec.Kind, &rec.Namespace, &rec.Name, &labelsRaw, &ownersRaw, &rec.FirstSeenAt, &rec.LastUpdatedAt, &rec.DeletedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if len(labelsRaw) > 0 {
		_ = json.Unmarshal(labelsRaw, &rec.Labels)
	}
	if len(ownersRaw) > 0 {
		_ = json.Unmarshal(ownersRaw, &rec.OwnerReferences)
	}
	return &rec, nil
}
