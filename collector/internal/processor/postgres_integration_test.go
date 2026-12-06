package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	"github.com/kube-hardening/collector/internal/inventory"
	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/securitycontext"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

func TestPostgresEndToEndPersistenceProcessingAndRetention(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN not set; skipping live PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := postgres.Open(ctx, postgres.StoreOptions{DSN: dsn})
	if err != nil {
		t.Fatalf("postgres.Open: %v", err)
	}
	t.Cleanup(store.Close)

	// 1. Migrations must be idempotent across restarts.
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate #1: %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate #2 (idempotency): %v", err)
	}

	clusterID := fmt.Sprintf("pg-integ-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		for _, tbl := range []string{"communication_edges", "normalized_flows", "network_events", "workloads", "pod_ip_history", "resource_history", "resources", "collection_health"} {
			if _, err := store.Pool().Exec(cleanCtx, "DELETE FROM "+tbl+" WHERE cluster_id = $1", clusterID); err != nil {
				t.Errorf("cleanup %s for %s: %v", tbl, clusterID, err)
			}
		}
	})

	invRepo := inventory.NewRepository(store, nil)
	pgSink, err := postgres.NewSink(store, invRepo, postgres.SinkOptions{
		ClusterID:        clusterID,
		NetworkBatchSize: 10,
		FlushInterval:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("postgres.NewSink: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)

	// 2. Persist initial synchronized snapshot (Deployment -> ReplicaSet -> Pod + Service + NetworkPolicy).
	depRaw := json.RawMessage(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"demo","uid":"dep-uid-1","resourceVersion":"100","labels":{"app":"web"}},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"demo/web:v1"}]}}}}`)
	rsRaw := json.RawMessage(`{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"web-rs","namespace":"demo","uid":"rs-uid-1","resourceVersion":"101","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"web","uid":"dep-uid-1","controller":true}]}}`)
	podRaw := json.RawMessage(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web-rs-aaa","namespace":"demo","uid":"pod-uid-1","resourceVersion":"102","labels":{"app":"web"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"web-rs","uid":"rs-uid-1","controller":true}]},"spec":{"nodeName":"worker-1","containers":[{"name":"web","image":"demo/web:v1"}]},"status":{"phase":"Running","podIP":"10.244.1.42"}}`)
	svcRaw := json.RawMessage(`{"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"demo","uid":"svc-uid-1","resourceVersion":"103"},"spec":{"type":"ClusterIP","clusterIP":"10.96.1.10","selector":{"app":"web"},"ports":[{"port":80,"targetPort":8080}]}}`)
	npRaw := json.RawMessage(`{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"web-policy","namespace":"demo","uid":"np-uid-1","resourceVersion":"104"},"spec":{"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Egress"]}}`)

	snap := models.ResourceSnapshot{
		SchemaVersion:       models.SchemaVersion,
		ClusterID:           clusterID,
		CapturedAt:          now.Add(-2 * time.Minute),
		Synced:              true,
		DiscoveredResources: []string{"apps/v1/deployments", "apps/v1/replicasets", "v1/pods", "v1/services", "networking.k8s.io/v1/networkpolicies"},
		ResourceCounts:      map[string]int{"apps/v1/deployments": 1, "apps/v1/replicasets": 1, "v1/pods": 1, "v1/services": 1, "networking.k8s.io/v1/networkpolicies": 1},
		Items: map[string][]json.RawMessage{
			"apps/v1/deployments":                  {depRaw},
			"apps/v1/replicasets":                  {rsRaw},
			"v1/pods":                              {podRaw},
			"v1/services":                          {svcRaw},
			"networking.k8s.io/v1/networkpolicies": {npRaw},
		},
	}
	if err := pgSink.WriteResourceSnapshot(ctx, snap); err != nil {
		t.Fatalf("WriteResourceSnapshot: %v", err)
	}

	// Verify unsynced snapshot does NOT delete existing inventory!
	if err := pgSink.WriteResourceSnapshot(ctx, models.ResourceSnapshot{
		SchemaVersion: models.SchemaVersion, ClusterID: clusterID, CapturedAt: now, Synced: false,
		DiscoveredResources: []string{"apps/v1/deployments"}, Items: map[string][]json.RawMessage{},
	}); err != nil {
		t.Fatalf("WriteResourceSnapshot unsynced: %v", err)
	}

	// Verify MODIFIED event appends history while duplicate snapshot does not spam history.
	depMod := json.RawMessage(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"demo","uid":"dep-uid-1","resourceVersion":"105","labels":{"app":"web","tier":"frontend"}},"spec":{"replicas":2,"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"demo/web:v2"}]}}}}`)
	if err := pgSink.PublishResourceEvent(ctx, models.ResourceEvent{
		SchemaVersion: models.SchemaVersion, ClusterID: clusterID, CollectedAt: now.Add(-1 * time.Minute),
		EventType: models.ResourceEventModified, APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo",
		Name: "web", UID: "dep-uid-1", ResourceVersion: "105", Resource: depMod,
	}); err != nil {
		t.Fatalf("PublishResourceEvent MODIFIED: %v", err)
	}

	// 3. Publish batched network flows including duplicate UUID, external drop, and reply packet.
	obs1 := now.Add(-30 * time.Second)
	flowInternal := json.RawMessage(`{"uuid":"dup-uuid-1","verdict":"FORWARDED","traffic_direction":"EGRESS","is_reply":false,"IP":{"source":"10.244.1.42","destination":"10.244.2.99","ipVersion":"IPv4"},"l4":{"TCP":{"source_port":40000,"destination_port":5432}},"source":{"namespace":"demo","pod_name":"web-rs-aaa"},"destination":{"namespace":"demo","pod_name":"db-0","workloads":[{"name":"db","kind":"StatefulSet"}]}}`)
	flowReply := json.RawMessage(`{"uuid":"reply-uuid-1","verdict":"FORWARDED","traffic_direction":"EGRESS","is_reply":true,"IP":{"source":"10.244.2.99","destination":"10.244.1.42","ipVersion":"IPv4"},"l4":{"TCP":{"source_port":5432,"destination_port":40000}},"source":{"namespace":"demo","pod_name":"db-0","workloads":[{"name":"db","kind":"StatefulSet"}]},"destination":{"namespace":"demo","pod_name":"web-rs-aaa"}}`)
	flowExtDrop := json.RawMessage(`{"uuid":"drop-uuid-1","verdict":"DROPPED","drop_reason_desc":"POLICY_DENIED","traffic_direction":"EGRESS","IP":{"source":"10.244.1.42","destination":"1.1.1.1","ipVersion":"IPv4"},"l4":{"TCP":{"source_port":40001,"destination_port":443}},"source":{"namespace":"demo","pod_name":"web-rs-aaa"},"destination":{"identity":2,"labels":["reserved:world"]}}`)

	for _, raw := range []json.RawMessage{flowInternal, flowInternal, flowReply, flowExtDrop} {
		if err := pgSink.PublishNetworkEvent(ctx, models.NetworkEvent{
			SchemaVersion: models.SchemaVersion, ClusterID: clusterID, CollectedAt: now, ObservedAt: &obs1,
			EventKind: models.NetworkEventKindFlow, NodeName: "worker-1", OriginalNetworkEvent: raw,
		}); err != nil {
			t.Fatalf("PublishNetworkEvent: %v", err)
		}
	}

	// Close flushes all queued batches cleanly before processing.
	if err := pgSink.Close(); err != nil {
		t.Fatalf("pgSink.Close: %v", err)
	}

	// Verify duplicate UUID deduplication in network_events (4 published, 1 dup -> 3 rows).
	var rawCount int
	if err := store.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM network_events WHERE cluster_id = $1`, clusterID).Scan(&rawCount); err != nil {
		t.Fatalf("count network_events: %v", err)
	}
	if rawCount != 3 {
		t.Fatalf("expected 3 deduplicated network_events, got %d", rawCount)
	}

	// 4. Run processing engine (NormalizeBatch + AggregateBatch twice to verify restart idempotency).
	engine := NewEngine(store, Options{
		ClusterID: clusterID,
		Retention: RetentionPolicy{
			RawNetworkEvents:   10 * time.Second,
			NormalizedFlows:    10 * time.Second,
			CommunicationEdges: 24 * time.Hour,
			ResourceHistory:    24 * time.Hour,
			DeleteBatchLimit:   500,
		},
	})
	if n, err := engine.NormalizeBatch(ctx); err != nil || n != 3 {
		t.Fatalf("NormalizeBatch #1: n=%d err=%v", n, err)
	}
	if n, err := engine.NormalizeBatch(ctx); err != nil || n != 0 {
		t.Fatalf("NormalizeBatch #2 (idempotent restart): n=%d err=%v", n, err)
	}
	if n, err := engine.AggregateBatch(ctx); err != nil || n != 3 {
		t.Fatalf("AggregateBatch #1: n=%d err=%v", n, err)
	}
	if n, err := engine.AggregateBatch(ctx); err != nil || n != 0 {
		t.Fatalf("AggregateBatch #2 (idempotent restart): n=%d err=%v", n, err)
	}

	// 5. Verify SecurityContext query interface returns full workload context + ANL.
	svc := securitycontext.NewService(store)
	secCtx, err := svc.GetWorkloadContext(ctx, securitycontext.WorkloadQuery{
		ClusterID:    clusterID,
		Namespace:    "demo",
		WorkloadName: "web",
		Window:       aggregation.ObservationWindow{Start: now.Add(-10 * time.Minute), End: now.Add(time.Minute)},
	})
	if err != nil {
		t.Fatalf("GetWorkloadContext: %v", err)
	}
	if secCtx.Workload.Kind != "Deployment" || secCtx.Workload.Name != "web" {
		t.Errorf("unexpected workload: %+v", secCtx.Workload)
	}
	if len(secCtx.AssociatedPods) != 1 || len(secCtx.CandidateServices) != 1 || len(secCtx.CandidatePolicies) != 1 {
		t.Errorf("expected 1 pod, 1 service, 1 policy; got pods=%d svc=%d pol=%d",
			len(secCtx.AssociatedPods), len(secCtx.CandidateServices), len(secCtx.CandidatePolicies))
	}
	if len(secCtx.ConfigurationHistory) < 2 {
		t.Errorf("expected >= 2 history entries (SNAPSHOT + MODIFIED), got %d", len(secCtx.ConfigurationHistory))
	}
	if len(secCtx.AggregatedNetworkLogs.Outbound) != 1 || secCtx.AggregatedNetworkLogs.Outbound[0].Peer != "db" {
		t.Errorf("expected 1 outbound edge to db, got %+v", secCtx.AggregatedNetworkLogs.Outbound)
	}
	if len(secCtx.AggregatedNetworkLogs.Inbound) != 0 {
		t.Errorf("reply packet must NOT create inbound edge: %+v", secCtx.AggregatedNetworkLogs.Inbound)
	}
	if len(secCtx.AggregatedNetworkLogs.DroppedAttempts) != 1 || secCtx.AggregatedNetworkLogs.DroppedAttempts[0].EndpointKey != "ext-ip:1.1.1.1" {
		t.Errorf("expected 1 dropped external attempt, got %+v", secCtx.AggregatedNetworkLogs.DroppedAttempts)
	}

	// 6. Verify retention deletes old processed flows while keeping current resources inventory intact.
	_, _ = store.Pool().Exec(ctx, `UPDATE network_events SET collected_at = NOW() - interval '1 hour' WHERE cluster_id = $1`, clusterID)
	_, _ = store.Pool().Exec(ctx, `UPDATE normalized_flows SET observed_at = NOW() - interval '1 hour' WHERE cluster_id = $1`, clusterID)
	retRes, err := engine.RunRetention(ctx)
	if err != nil {
		t.Fatalf("RunRetention: %v", err)
	}
	if retRes.RawDeleted != 3 {
		t.Errorf("expected 3 aged raw flows deleted by retention, got %+v", retRes)
	}
	var activeResources int
	_ = store.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM resources WHERE cluster_id = $1 AND deleted_at IS NULL`, clusterID).Scan(&activeResources)
	if activeResources != 5 {
		t.Errorf("retention must NEVER delete current resources inventory; got %d active resources", activeResources)
	}
}
