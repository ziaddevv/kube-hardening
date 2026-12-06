package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kube-hardening/collector/internal/api"
	"github.com/kube-hardening/collector/internal/api/handlers"
	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/inventory"
	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/processor"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

func TestMiddlewareReadOnlyCORSValidationAndEdgeIDs(t *testing.T) {
	// Router with nil store is sufficient to test middleware, /healthz, and parameter validation.
	router := api.NewRouter(nil, api.RouterOptions{
		DefaultClusterID:   "security-lab",
		AllowedCORSOrigins: []string{"http://localhost:5173"},
	})

	// 1. /healthz works even without DB.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing security header X-Content-Type-Options")
	}

	// 2. Read-only method enforcement rejects POST/PUT/DELETE.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req = httptest.NewRequest(method, "/api/v1/workloads", nil)
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/v1/workloads = %d, want 405", method, rec.Code)
		}
	}

	// 3. CORS allowlist allows configured origin and omits header for untrusted origin.
	req = httptest.NewRequest(http.MethodOptions, "/api/v1/graph", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Errorf("allowed CORS preflight failed: status=%d header=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("untrusted origin must not receive CORS header, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 4. Input validation errors return structured 400 / 403 JSON responses.
	validationCases := []struct {
		path string
		want int
	}{
		{"/api/v1/graph?window=30d", http.StatusBadRequest},
		{"/api/v1/graph?from=2026-12-06T02:00:00Z&to=2026-12-06T01:00:00Z", http.StatusBadRequest},
		{"/api/v1/graph?destination_port=99999", http.StatusBadRequest},
		{"/api/v1/workloads?state=invalid", http.StatusBadRequest},
		{"/api/v1/workloads?limit=-5", http.StatusBadRequest},
		{"/api/v1/workloads/not-a-valid-id", http.StatusBadRequest},
		{"/api/v1/edges/invalid-edge-id", http.StatusBadRequest},
		{"/api/v1/resources?kind=Secret", http.StatusForbidden},
	}
	for _, tc := range validationCases {
		req = httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("GET %s = %d, want %d (body: %s)", tc.path, rec.Code, tc.want, rec.Body.String())
		}
		var errResp apimodels.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp.Error.Code == "" {
			t.Errorf("GET %s did not return structured ErrorResponse: %s", tc.path, rec.Body.String())
		}
	}

	// 5. Edge ID encode/decode roundtrip (with port and portless).
	p := 7070
	eid := handlers.EncodeEdgeID("security-lab", "k8s:boutique/Deployment/frontend", "k8s:boutique/Deployment/cartservice", "TCP", &p)
	desc, err := handlers.DecodeEdgeID(eid)
	if err != nil || desc.ClusterID != "security-lab" || desc.DstPort == nil || *desc.DstPort != 7070 {
		t.Fatalf("DecodeEdgeID roundtrip failed: desc=%+v err=%v", desc, err)
	}
	icmpID := handlers.EncodeEdgeID("security-lab", "k8s:demo/Deployment/a", "ext-ip:1.1.1.1", "ICMPv4", nil)
	icmpDesc, err := handlers.DecodeEdgeID(icmpID)
	if err != nil || icmpDesc.DstPort != nil || icmpDesc.Protocol != "ICMPV4" {
		t.Fatalf("DecodeEdgeID portless roundtrip failed: desc=%+v err=%v", icmpDesc, err)
	}
}

func TestAPIEndToEndWithReadOnlyPostgresRole(t *testing.T) {
	writeDSN := os.Getenv("TEST_POSTGRES_DSN")
	roDSN := os.Getenv("TEST_POSTGRES_RO_DSN")
	if writeDSN == "" {
		t.Skip("TEST_POSTGRES_DSN not set; skipping live PostgreSQL API integration test")
	}
	if roDSN == "" {
		roDSN = writeDSN
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Seed isolated test cluster using write role.
	writeStore, err := postgres.Open(ctx, postgres.StoreOptions{DSN: writeDSN})
	if err != nil {
		t.Fatalf("open write postgres: %v", err)
	}
	t.Cleanup(writeStore.Close)
	if err := writeStore.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	clusterID := fmt.Sprintf("api-integ-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		for _, tbl := range []string{"communication_edges", "normalized_flows", "network_events", "workloads", "pod_ip_history", "resource_history", "resources", "collection_health"} {
			if _, err := writeStore.Pool().Exec(cleanCtx, "DELETE FROM "+tbl+" WHERE cluster_id = $1", clusterID); err != nil {
				t.Errorf("cleanup %s for %s: %v", tbl, clusterID, err)
			}
		}
	})

	seedTestCluster(t, ctx, writeStore, clusterID)

	// Run API strictly backed by the read-only PostgreSQL role!
	roStore, err := postgres.Open(ctx, postgres.StoreOptions{DSN: roDSN})
	if err != nil {
		t.Fatalf("open read-only postgres: %v", err)
	}
	defer roStore.Close()

	router := api.NewRouter(roStore, api.RouterOptions{
		DefaultClusterID:   clusterID,
		AllowedCORSOrigins: []string{"http://localhost:5173"},
		StorageBudgetMB:    2048,
	})

	getJSON := func(path string, target any) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200 (body: %s)", path, rec.Code, rec.Body.String())
		}
		if target != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), target); err != nil {
				t.Fatalf("GET %s invalid JSON: %v\nbody: %s", path, err, rec.Body.String())
			}
		}
		return rec
	}

	// 1. /readyz & /api/v1/status (verify read-only role detection if RO DSN provided)
	getJSON("/readyz", nil)
	var statusResp apimodels.SystemStatusResponse
	getJSON("/api/v1/status?cluster_id="+clusterID, &statusResp)
	if !statusResp.APIAvailable || !statusResp.DatabaseConnected {
		t.Fatalf("expected API and DB connected in status: %+v", statusResp)
	}
	if os.Getenv("TEST_POSTGRES_RO_DSN") != "" && !statusResp.DatabaseReadOnly {
		t.Errorf("expected database_read_only=true when using kube_hardening_ro")
	}

	// 2. Clusters, overview, namespaces
	var overview apimodels.ClusterOverviewResponse
	getJSON("/api/v1/clusters/"+clusterID+"/overview?window=1h", &overview)
	if overview.ActiveWorkloads < 2 || overview.ExternalRelationships < 1 || overview.DroppedObservations < 1 {
		t.Errorf("unexpected cluster overview: %+v", overview)
	}

	var nsResp struct {
		Namespaces []apimodels.NamespaceSummary `json:"namespaces"`
	}
	getJSON("/api/v1/clusters/"+clusterID+"/namespaces", &nsResp)
	if len(nsResp.Namespaces) < 2 {
		t.Errorf("expected >= 2 namespaces, got %+v", nsResp.Namespaces)
	}

	// 3. Workloads list (active, deleted, pagination, search)
	var wlList struct {
		Workloads  []apimodels.WorkloadItem `json:"workloads"`
		Pagination apimodels.PaginationMeta `json:"pagination"`
	}
	getJSON("/api/v1/workloads?cluster_id="+clusterID+"&namespace=shop&state=active", &wlList)
	if len(wlList.Workloads) != 2 {
		t.Fatalf("expected 2 active shop workloads (web + idle-worker), got %d: %+v", len(wlList.Workloads), wlList.Workloads)
	}
	var webID string
	for _, wl := range wlList.Workloads {
		if wl.Name == "web" {
			webID = wl.ID
		}
	}
	if webID == "" {
		t.Fatalf("web workload not found in %+v", wlList.Workloads)
	}

	var deletedList struct {
		Workloads []apimodels.WorkloadItem `json:"workloads"`
	}
	getJSON("/api/v1/workloads?cluster_id="+clusterID+"&state=deleted", &deletedList)
	if len(deletedList.Workloads) != 1 || deletedList.Workloads[0].Name != "legacy-job" {
		t.Errorf("expected 1 deleted workload (legacy-job), got %+v", deletedList.Workloads)
	}

	// 4. Graph API: namespace filter preserves external + cross-namespace; reply excluded; exact time window!
	var graph5m apimodels.GraphResponse
	rec5m := getJSON("/api/v1/graph?cluster_id="+clusterID+"&namespace=shop&window=5m&include_external=true&include_dropped=true", &graph5m)
	if graph5m.Metadata.ObservationWindow.Resolution != "exact_flows" {
		t.Errorf("expected exact_flows resolution for 5m window, got %q", graph5m.Metadata.ObservationWindow.Resolution)
	}
	// Verify ETag conditional polling returns 304 Not Modified!
	etag := rec5m.Header().Get("ETag")
	if etag == "" {
		t.Errorf("expected ETag header on graph response")
	} else {
		condReq := httptest.NewRequest(http.MethodGet, "/api/v1/graph?cluster_id="+clusterID+"&namespace=shop&window=5m&include_external=true&include_dropped=true", nil)
		condReq.Header.Set("If-None-Match", etag)
		condRec := httptest.NewRecorder()
		router.ServeHTTP(condRec, condReq)
		if condRec.Code != http.StatusNotModified {
			t.Errorf("expected 304 Not Modified for matching ETag, got %d", condRec.Code)
		}
	}

	// Verify graph integrity: every edge source/target exists in nodes!
	nodeSet := make(map[string]apimodels.GraphNode, len(graph5m.Nodes))
	for _, n := range graph5m.Nodes {
		nodeSet[n.ID] = n
	}
	var sawCrossNS, sawExtDrop bool
	var sampleEdgeID string
	for _, e := range graph5m.Edges {
		if _, ok := nodeSet[e.Source]; !ok {
			t.Errorf("edge %s references missing source node %s", e.ID, e.Source)
		}
		if _, ok := nodeSet[e.Target]; !ok {
			t.Errorf("edge %s references missing target node %s", e.ID, e.Target)
		}
		if e.Source == "k8s:payments/Deployment/pay" && e.Target == "k8s:shop/Deployment/web" {
			t.Errorf("spurious reverse edge generated from reply packet: %+v", e)
		}
		if e.CrossNamespace && e.Target == "k8s:payments/Deployment/pay" {
			sawCrossNS = true
			sampleEdgeID = e.ID
		}
		if e.IsExternal && e.DroppedObservations > 0 {
			sawExtDrop = true
		}
		// Flow from 25 minutes ago (port 9999) MUST NOT appear in 5m window!
		if e.DestinationPort != nil && *e.DestinationPort == 9999 {
			t.Errorf("25m-old flow leaked into 5m window! edge=%+v", e)
		}
	}
	if !sawCrossNS || !sawExtDrop {
		t.Fatalf("expected cross-namespace and dropped external edges in 5m shop graph; sawCrossNS=%v sawExtDrop=%v edges=%+v", sawCrossNS, sawExtDrop, graph5m.Edges)
	}

	// Now query 1h window: the 25m-old edge (port 9999) MUST appear!
	var graph1h apimodels.GraphResponse
	getJSON("/api/v1/graph?cluster_id="+clusterID+"&namespace=shop&window=1h&include_inactive=true", &graph1h)
	sawOldPort9999 := false
	sawIdleNode := false
	for _, e := range graph1h.Edges {
		if e.DestinationPort != nil && *e.DestinationPort == 9999 {
			sawOldPort9999 = true
		}
	}
	for _, n := range graph1h.Nodes {
		if n.Name == "idle-worker" && !n.HasTraffic {
			sawIdleNode = true
		}
	}
	if !sawOldPort9999 {
		t.Errorf("expected 25m-old edge (port 9999) to appear in 1h window")
	}
	if !sawIdleNode {
		t.Errorf("expected inactive workload 'idle-worker' when include_inactive=true")
	}

	// 5. Edge details & flows
	var edgeDetail apimodels.EdgeDetailResponse
	getJSON("/api/v1/edges/"+sampleEdgeID+"?window=15m", &edgeDetail)
	if edgeDetail.Edge.ID != sampleEdgeID || len(edgeDetail.RepresentativeFlows) == 0 {
		t.Errorf("unexpected edge detail: %+v", edgeDetail)
	}
	getJSON("/api/v1/edges/"+sampleEdgeID+"/flows?window=15m&limit=10", nil)

	// 5b. Cluster-wide flow explorer & single flow raw event inspection
	var flowList struct {
		Flows []struct {
			ID       int64  `json:"id"`
			Protocol string `json:"protocol"`
			Verdict  string `json:"verdict"`
			NodeName string `json:"node_name"`
		} `json:"flows"`
		Pagination apimodels.PaginationMeta `json:"pagination"`
	}
	getJSON("/api/v1/flows?cluster_id="+clusterID+"&namespace=shop&window=1h&limit=10", &flowList)
	if len(flowList.Flows) == 0 || flowList.Pagination.Total == 0 {
		t.Fatalf("expected non-empty cluster flows, got %+v", flowList)
	}
	var flowDetail struct {
		RawEventRetained bool            `json:"raw_event_retained"`
		OriginalEvent    json.RawMessage `json:"original_event"`
	}
	getJSON(fmt.Sprintf("/api/v1/flows/%d", flowList.Flows[0].ID), &flowDetail)
	if !flowDetail.RawEventRetained || len(flowDetail.OriginalEvent) == 0 {
		t.Errorf("expected retained original_event for recent flow, got %+v", flowDetail)
	}

	// Verify include_internal=false on graph filters out internal-only edges while keeping external
	var extOnlyGraph apimodels.GraphResponse
	getJSON("/api/v1/graph?cluster_id="+clusterID+"&namespace=shop&window=1h&include_internal=false&include_external=true&include_dropped=true", &extOnlyGraph)
	for _, e := range extOnlyGraph.Edges {
		if !e.IsExternal {
			t.Errorf("expected only external edges when include_internal=false, got %+v", e)
		}
	}

	// 6. Workload detail, connections, flows, config (JSON + YAML), pods, services, policies, ANL, security-context
	getJSON("/api/v1/workloads/"+webID+"?window=1h", nil)
	getJSON("/api/v1/workloads/"+webID+"/connections?window=1h", nil)
	getJSON("/api/v1/workloads/"+webID+"/flows?window=1h&limit=10", nil)
	getJSON("/api/v1/workloads/"+webID+"/pods", nil)
	getJSON("/api/v1/workloads/"+webID+"/services", nil)
	getJSON("/api/v1/workloads/"+webID+"/policies", nil)
	getJSON("/api/v1/workloads/"+webID+"/anl?window=1h", nil)
	getJSON("/api/v1/workloads/"+webID+"/security-context?window=1h", nil)

	// Config JSON + YAML & verify sensitive env redacted
	cfgRec := getJSON("/api/v1/workloads/"+webID+"/configuration", nil)
	if strings.Contains(cfgRec.Body.String(), "super-secret-db-pass") {
		t.Fatalf("sensitive env value leaked through configuration endpoint!")
	}
	yamlReq := httptest.NewRequest(http.MethodGet, "/api/v1/workloads/"+webID+"/configuration?format=yaml", nil)
	yamlRec := httptest.NewRecorder()
	router.ServeHTTP(yamlRec, yamlReq)
	if yamlRec.Code != http.StatusOK || !strings.Contains(yamlRec.Header().Get("Content-Type"), "application/yaml") || !strings.Contains(yamlRec.Body.String(), "kind: Deployment") {
		t.Fatalf("YAML configuration response unexpected: status=%d ct=%q body=%s", yamlRec.Code, yamlRec.Header().Get("Content-Type"), yamlRec.Body.String())
	}

	// 7. Resources, resource history, policies
	var resList struct {
		Resources []apimodels.ResourceItem `json:"resources"`
	}
	getJSON("/api/v1/resources?cluster_id="+clusterID+"&namespace=shop", &resList)
	if len(resList.Resources) == 0 {
		t.Errorf("expected non-empty shop resources")
	}
	getJSON("/api/v1/resources/"+clusterID+":dep-web-uid/history", nil)

	var polList struct {
		Policies []apimodels.PolicyItem `json:"policies"`
	}
	getJSON("/api/v1/policies?cluster_id="+clusterID+"&namespace=shop", &polList)
	if len(polList.Policies) != 1 || polList.Policies[0].Name != "web-netpol" {
		t.Errorf("expected 1 policy (web-netpol), got %+v", polList.Policies)
	}
	getJSON("/api/v1/policies/"+clusterID+":np-web-uid", nil)
}

func seedTestCluster(t *testing.T, ctx context.Context, store *postgres.Store, clusterID string) {
	t.Helper()
	invRepo := inventory.NewRepository(store, nil)
	pgSink, err := postgres.NewSink(store, invRepo, postgres.SinkOptions{
		ClusterID:        clusterID,
		NetworkBatchSize: 10,
		FlushInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)

	snap := models.ResourceSnapshot{
		SchemaVersion: models.SchemaVersion,
		ClusterID:     clusterID,
		CapturedAt:    now.Add(-30 * time.Minute),
		Synced:        true,
		DiscoveredResources: []string{
			"v1/namespaces", "apps/v1/deployments", "apps/v1/replicasets", "v1/pods",
			"v1/services", "networking.k8s.io/v1/networkpolicies",
		},
		Items: map[string][]json.RawMessage{
			"v1/namespaces": {
				json.RawMessage(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"shop","uid":"ns-shop-uid","resourceVersion":"1"}}`),
				json.RawMessage(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"payments","uid":"ns-pay-uid","resourceVersion":"2"}}`),
			},
			"apps/v1/deployments": {
				json.RawMessage(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"shop","uid":"dep-web-uid","resourceVersion":"10","labels":{"app":"web"}},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"shop/web:v1","env":[{"name":"DB_PASSWORD","value":"super-secret-db-pass"}]}]}}}}`),
				json.RawMessage(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"idle-worker","namespace":"shop","uid":"dep-idle-uid","resourceVersion":"11","labels":{"app":"idle-worker"}},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app":"idle-worker"}},"spec":{"containers":[{"name":"worker","image":"shop/worker:v1"}]}}}}`),
				json.RawMessage(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"pay","namespace":"payments","uid":"dep-pay-uid","resourceVersion":"12","labels":{"app":"pay"}},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app":"pay"}},"spec":{"containers":[{"name":"pay","image":"pay/api:v1"}]}}}}`),
			},
			"apps/v1/replicasets": {
				json.RawMessage(`{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"web-rs","namespace":"shop","uid":"rs-web-uid","resourceVersion":"20","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"web","uid":"dep-web-uid","controller":true}]}}`),
				json.RawMessage(`{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"pay-rs","namespace":"payments","uid":"rs-pay-uid","resourceVersion":"21","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"pay","uid":"dep-pay-uid","controller":true}]}}`),
			},
			"v1/pods": {
				json.RawMessage(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web-rs-1","namespace":"shop","uid":"pod-web-uid","resourceVersion":"30","labels":{"app":"web"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"web-rs","uid":"rs-web-uid","controller":true}]},"spec":{"nodeName":"worker-1","containers":[{"name":"web","image":"shop/web:v1"}]},"status":{"phase":"Running","podIP":"10.244.1.10"}}`),
				json.RawMessage(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pay-rs-1","namespace":"payments","uid":"pod-pay-uid","resourceVersion":"31","labels":{"app":"pay"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"pay-rs","uid":"rs-pay-uid","controller":true}]},"spec":{"nodeName":"worker-2","containers":[{"name":"pay","image":"pay/api:v1"}]},"status":{"phase":"Running","podIP":"10.244.2.20"}}`),
			},
			"v1/services": {
				json.RawMessage(`{"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"shop","uid":"svc-web-uid","resourceVersion":"40"},"spec":{"type":"ClusterIP","clusterIP":"10.96.10.1","selector":{"app":"web"},"ports":[{"port":80,"targetPort":8080}]}}`),
			},
			"networking.k8s.io/v1/networkpolicies": {
				json.RawMessage(`{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"web-netpol","namespace":"shop","uid":"np-web-uid","resourceVersion":"50"},"spec":{"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Egress"],"egress":[{"ports":[{"protocol":"TCP","port":8443}]}]}}`),
			},
		},
	}
	if err := pgSink.WriteResourceSnapshot(ctx, snap); err != nil {
		t.Fatalf("WriteResourceSnapshot: %v", err)
	}

	// Register idle-worker and a deleted historical workload in workloads table.
	_, err = store.Pool().Exec(ctx, `
		INSERT INTO workloads (cluster_id, namespace, kind, name, controller_uid, workload_key, labels, first_seen_at, last_seen_at, deleted_at)
		VALUES
		  ($1, 'shop', 'Deployment', 'idle-worker', 'dep-idle-uid', 'shop/Deployment/idle-worker', '{"app":"idle-worker"}'::jsonb, $2, $2, NULL),
		  ($1, 'shop', 'Job', 'legacy-job', 'job-old-uid', 'shop/Job/legacy-job', '{"app":"legacy"}'::jsonb, $3, $3, $2)
	`, clusterID, now.Add(-10*time.Minute), now.Add(-40*time.Minute))
	if err != nil {
		t.Fatalf("seed workloads: %v", err)
	}

	// Emit flows:
	// (a) 25m ago: shop/web -> payments/pay TCP/9999 (must NOT appear in 5m window, MUST appear in 1h window)
	tOld := now.Add(-25 * time.Minute)
	// (b) 1m ago: shop/web -> payments/pay TCP/8443 (cross-namespace, FORWARDED)
	tRecent := now.Add(-1 * time.Minute)
	// (c) 1m ago: reply payments/pay -> shop/web (must NOT create reverse edge)
	// (d) 1m ago: shop/web -> 1.1.1.1 TCP/443 (external DROPPED POLICY_DENIED)
	flows := []struct {
		obs time.Time
		raw string
	}{
		{tOld, `{"uuid":"api-old-1","verdict":"FORWARDED","traffic_direction":"EGRESS","is_reply":false,"IP":{"source":"10.244.1.10","destination":"10.244.2.20","ipVersion":"IPv4"},"l4":{"TCP":{"source_port":41000,"destination_port":9999}},"source":{"namespace":"shop","pod_name":"web-rs-1"},"destination":{"namespace":"payments","pod_name":"pay-rs-1"}}`},
		{tRecent, `{"uuid":"api-rec-1","verdict":"FORWARDED","traffic_direction":"EGRESS","is_reply":false,"IP":{"source":"10.244.1.10","destination":"10.244.2.20","ipVersion":"IPv4"},"l4":{"TCP":{"source_port":41001,"destination_port":8443}},"source":{"namespace":"shop","pod_name":"web-rs-1"},"destination":{"namespace":"payments","pod_name":"pay-rs-1"}}`},
		{tRecent, `{"uuid":"api-rep-1","verdict":"FORWARDED","traffic_direction":"EGRESS","is_reply":true,"IP":{"source":"10.244.2.20","destination":"10.244.1.10","ipVersion":"IPv4"},"l4":{"TCP":{"source_port":8443,"destination_port":41001}},"source":{"namespace":"payments","pod_name":"pay-rs-1"},"destination":{"namespace":"shop","pod_name":"web-rs-1"}}`},
		{tRecent, `{"uuid":"api-ext-1","verdict":"DROPPED","drop_reason_desc":"POLICY_DENIED","traffic_direction":"EGRESS","IP":{"source":"10.244.1.10","destination":"1.1.1.1","ipVersion":"IPv4"},"l4":{"TCP":{"source_port":41002,"destination_port":443}},"source":{"namespace":"shop","pod_name":"web-rs-1"},"destination":{"identity":2,"labels":["reserved:world"]}}`},
	}
	for _, f := range flows {
		obs := f.obs
		if err := pgSink.PublishNetworkEvent(ctx, models.NetworkEvent{
			SchemaVersion: models.SchemaVersion, ClusterID: clusterID, CollectedAt: now, ObservedAt: &obs,
			EventKind: models.NetworkEventKindFlow, NodeName: "worker-1", OriginalNetworkEvent: json.RawMessage(f.raw),
		}); err != nil {
			t.Fatalf("PublishNetworkEvent: %v", err)
		}
	}
	if err := pgSink.Close(); err != nil {
		t.Fatalf("pgSink.Close: %v", err)
	}

	eng := processor.NewEngine(store, processor.Options{ClusterID: clusterID})
	if _, err := eng.NormalizeBatch(ctx); err != nil {
		t.Fatalf("NormalizeBatch: %v", err)
	}
	if _, err := eng.AggregateBatch(ctx); err != nil {
		t.Fatalf("AggregateBatch: %v", err)
	}
}
