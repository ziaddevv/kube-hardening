package kubernetes

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/output"
)

type captureSink struct {
	mu        sync.Mutex
	events    []models.ResourceEvent
	snapshots []models.ResourceSnapshot
}

func (s *captureSink) PublishNetworkEvent(context.Context, models.NetworkEvent) error { return nil }
func (s *captureSink) PublishResourceEvent(_ context.Context, evt models.ResourceEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, evt)
	return nil
}
func (s *captureSink) WriteResourceSnapshot(_ context.Context, snap models.ResourceSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snapshots = append(s.snapshots, snap)
	return nil
}
func (s *captureSink) Stats() output.SinkStats { return output.SinkStats{} }
func (s *captureSink) Close() error            { return nil }
func (s *captureSink) getEvents() []models.ResourceEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]models.ResourceEvent(nil), s.events...)
}
func (s *captureSink) latestSnapshot() (models.ResourceSnapshot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.snapshots) == 0 {
		return models.ResourceSnapshot{}, false
	}
	return s.snapshots[len(s.snapshots)-1], true
}

func coreDiscoveryLists(includeCilium bool) []*metav1.APIResourceList {
	lists := []*metav1.APIResourceList{
		{
			GroupVersion: "v1",
			APIResources: []metav1.APIResource{
				{Name: "namespaces", Kind: "Namespace", Namespaced: false},
				{Name: "nodes", Kind: "Node", Namespaced: false},
				{Name: "pods", Kind: "Pod", Namespaced: true},
				{Name: "services", Kind: "Service", Namespaced: true},
				{Name: "serviceaccounts", Kind: "ServiceAccount", Namespaced: true},
				{Name: "configmaps", Kind: "ConfigMap", Namespaced: true},
			},
		},
		{
			GroupVersion: "apps/v1",
			APIResources: []metav1.APIResource{
				{Name: "deployments", Kind: "Deployment", Namespaced: true},
				{Name: "replicasets", Kind: "ReplicaSet", Namespaced: true},
				{Name: "statefulsets", Kind: "StatefulSet", Namespaced: true},
				{Name: "daemonsets", Kind: "DaemonSet", Namespaced: true},
			},
		},
		{
			GroupVersion: "batch/v1",
			APIResources: []metav1.APIResource{
				{Name: "jobs", Kind: "Job", Namespaced: true},
				{Name: "cronjobs", Kind: "CronJob", Namespaced: true},
			},
		},
		{
			GroupVersion: "discovery.k8s.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "endpointslices", Kind: "EndpointSlice", Namespaced: true},
			},
		},
		{
			GroupVersion: "networking.k8s.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "networkpolicies", Kind: "NetworkPolicy", Namespaced: true},
			},
		},
		{
			GroupVersion: "rbac.authorization.k8s.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "roles", Kind: "Role", Namespaced: true},
				{Name: "rolebindings", Kind: "RoleBinding", Namespaced: true},
				{Name: "clusterroles", Kind: "ClusterRole", Namespaced: false},
				{Name: "clusterrolebindings", Kind: "ClusterRoleBinding", Namespaced: false},
			},
		},
	}
	if includeCilium {
		lists = append(lists, &metav1.APIResourceList{
			GroupVersion: "cilium.io/v2",
			APIResources: []metav1.APIResource{
				{Name: "ciliumnetworkpolicies", Kind: "CiliumNetworkPolicy", Namespaced: true},
				{Name: "ciliumclusterwidenetworkpolicies", Kind: "CiliumClusterwideNetworkPolicy", Namespaced: false},
				{Name: "ciliumendpoints", Kind: "CiliumEndpoint", Namespaced: true},
			},
		})
	}
	return lists
}

func newFakeDynamicClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		{Group: "", Version: "v1", Resource: "namespaces"}:                                "NamespaceList",
		{Group: "", Version: "v1", Resource: "nodes"}:                                     "NodeList",
		{Group: "", Version: "v1", Resource: "pods"}:                                      "PodList",
		{Group: "", Version: "v1", Resource: "services"}:                                  "ServiceList",
		{Group: "", Version: "v1", Resource: "serviceaccounts"}:                           "ServiceAccountList",
		{Group: "", Version: "v1", Resource: "configmaps"}:                                "ConfigMapList",
		{Group: "apps", Version: "v1", Resource: "deployments"}:                           "DeploymentList",
		{Group: "apps", Version: "v1", Resource: "replicasets"}:                           "ReplicaSetList",
		{Group: "apps", Version: "v1", Resource: "statefulsets"}:                          "StatefulSetList",
		{Group: "apps", Version: "v1", Resource: "daemonsets"}:                            "DaemonSetList",
		{Group: "batch", Version: "v1", Resource: "jobs"}:                                 "JobList",
		{Group: "batch", Version: "v1", Resource: "cronjobs"}:                             "CronJobList",
		{Group: "discovery.k8s.io", Version: "v1", Resource: "endpointslices"}:            "EndpointSliceList",
		{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}:                "NetworkPolicyList",
		{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"}:                  "RoleList",
		{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}:           "RoleBindingList",
		{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"}:           "ClusterRoleList",
		{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"}:    "ClusterRoleBindingList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}:            "CiliumNetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}: "CiliumClusterwideNetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints"}:                  "CiliumEndpointList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func TestSanitizeObjectRejectsSecretAndRedactsSensitiveFields(t *testing.T) {
	secret := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata":   map[string]any{"name": "db-creds", "namespace": "app"},
			"data":       map[string]any{"password": "c2VjcmV0"},
		},
	}
	if _, err := SanitizeObject(secret); err != ErrSecretDisallowed {
		t.Fatalf("expected ErrSecretDisallowed for Secret, got %v", err)
	}

	cm := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "app-cfg", "namespace": "app"},
			"data":       map[string]any{"DB_HOST": "pg.internal", "RAW_SECRET": "top-secret-value"},
		},
	}
	sanitizedCM, err := SanitizeObject(cm)
	if err != nil {
		t.Fatalf("SanitizeObject ConfigMap: %v", err)
	}
	if _, hasData := sanitizedCM.Object["data"]; hasData {
		t.Fatalf("expected ConfigMap data to be stripped")
	}
	keys, ok := sanitizedCM.Object["data_keys"].([]string)
	if !ok || len(keys) != 2 || keys[0] != "DB_HOST" {
		t.Fatalf("expected sorted data_keys metadata, got %#v", sanitizedCM.Object["data_keys"])
	}

	deploy := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":          "api",
				"namespace":     "app",
				"managedFields": []any{map[string]any{"manager": "kubectl"}},
				"annotations": map[string]any{
					"kubectl.kubernetes.io/last-applied-configuration": `{"secret":"old"}`,
					"custom/api-token":                  "tok-123",
					"deployment.kubernetes.io/revision": "3",
				},
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"containers": []any{
							map[string]any{
								"name":  "server",
								"image": "example/api:v1",
								"args": []any{
									"--port=8080",
									"--db-password=supersecret",
									"--token",
									"raw-token-val",
									"postgres://admin:mypw@db:5432/app",
								},
								"env": []any{
									map[string]any{"name": "PORT", "value": "8080"},
									map[string]any{"name": "DB_PASSWORD", "value": "hunter2"},
									map[string]any{
										"name": "JWT_KEY",
										"valueFrom": map[string]any{
											"secretKeyRef": map[string]any{
												"name": "jwt-secret",
												"key":  "signing-key",
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	sanitized, err := SanitizeObject(deploy)
	if err != nil {
		t.Fatalf("SanitizeObject Deployment: %v", err)
	}
	rawBytes, _ := json.Marshal(sanitized.Object)
	raw := string(rawBytes)

	for _, leaked := range []string{"supersecret", "raw-token-val", "mypw", "hunter2", "tok-123", "last-applied-configuration", "managedFields"} {
		if strings.Contains(raw, leaked) {
			t.Errorf("sensitive or stripped field %q leaked into sanitized object: %s", leaked, raw)
		}
	}
	for _, kept := range []string{`"PORT"`, `"8080"`, `"jwt-secret"`, `"signing-key"`, `"deployment.kubernetes.io/revision"`} {
		if !strings.Contains(raw, kept) {
			t.Errorf("expected non-sensitive field/reference %s to be preserved: %s", kept, raw)
		}
	}
}

func TestRetrieverInitialSnapshotWatchLifecycleAndMissingOptionalCRDs(t *testing.T) {
	initialPod := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":            "frontend-abc",
				"namespace":       "demo",
				"uid":             "pod-uid-1",
				"resourceVersion": "10",
				"labels":          map[string]any{"app": "frontend"},
				"ownerReferences": []any{
					map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "frontend-rs", "uid": "rs-uid-1"},
				},
			},
			"spec": map[string]any{
				"nodeName": "worker-1",
				"containers": []any{
					map[string]any{"name": "server", "image": "demo/frontend:v1"},
				},
			},
			"status": map[string]any{"podIP": "10.244.1.15"},
		},
	}
	initialNetPol := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata": map[string]any{
				"name":            "deny-all-egress",
				"namespace":       "demo",
				"uid":             "np-uid-1",
				"resourceVersion": "11",
			},
			"spec": map[string]any{
				"podSelector": map[string]any{"matchLabels": map[string]any{"app": "frontend"}},
				"policyTypes": []any{"Egress"},
				"egress":      []any{},
			},
		},
	}

	dynClient := newFakeDynamicClient(initialPod, initialNetPol)
	disco := &fakediscovery.FakeDiscovery{
		Fake: &k8stesting.Fake{
			// Omit Cilium CRDs intentionally to verify graceful handling of missing optional CRDs.
			Resources: coreDiscoveryLists(false),
		},
	}

	sink := &captureSink{}
	retriever, err := NewRetriever(Options{
		ClusterID:        "security-lab",
		ResyncPeriod:     time.Minute,
		SnapshotDebounce: 50 * time.Millisecond,
	}, dynClient, disco, sink)
	if err != nil {
		t.Fatalf("NewRetriever: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- retriever.Run(ctx)
	}()

	// Wait for initial cache sync and snapshot.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if retriever.Stats().Synced {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stats := retriever.Stats()
	if !stats.Synced {
		cancel()
		t.Fatalf("retriever did not finish initial sync within timeout")
	}
	if len(stats.SkippedOptionalCRDs) != 3 {
		t.Errorf("expected 3 skipped optional Cilium CRDs, got %v", stats.SkippedOptionalCRDs)
	}

	snap, ok := sink.latestSnapshot()
	if !ok || !snap.Synced {
		t.Fatalf("expected initial synced snapshot, got ok=%v snap=%+v", ok, snap)
	}
	if snap.ResourceCounts["v1/pods"] != 1 || snap.ResourceCounts["networking.k8s.io/v1/networkpolicies"] != 1 {
		t.Errorf("unexpected initial resource counts: %+v", snap.ResourceCounts)
	}

	// Verify ownership metadata preserved in pod snapshot.
	podJSON := string(snap.Items["v1/pods"][0])
	if !strings.Contains(podJSON, `"ReplicaSet"`) || !strings.Contains(podJSON, `"10.244.1.15"`) {
		t.Errorf("expected ownerReferences and podIP preserved in pod JSON: %s", podJSON)
	}

	// Trigger live ADDED, MODIFIED, and DELETED events on Deployments.
	deployGVR := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
	testDeploy := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":            "watch-test",
				"namespace":       "demo",
				"uid":             "dep-uid-1",
				"resourceVersion": "20",
				"labels":          map[string]any{"app": "watch-test"},
			},
			"spec": map[string]any{"replicas": int64(1)},
		},
	}
	if _, err := dynClient.Resource(deployGVR).Namespace("demo").Create(ctx, testDeploy, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create deployment: %v", err)
	}

	modifiedDeploy := testDeploy.DeepCopy()
	modifiedDeploy.SetResourceVersion("21")
	modifiedDeploy.SetLabels(map[string]string{"app": "watch-test", "tier": "updated"})
	if _, err := dynClient.Resource(deployGVR).Namespace("demo").Update(ctx, modifiedDeploy, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update deployment: %v", err)
	}

	if err := dynClient.Resource(deployGVR).Namespace("demo").Delete(ctx, "watch-test", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete deployment: %v", err)
	}

	// Wait for watch events to propagate.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		st := retriever.Stats()
		if st.AddedEvents >= 1 && st.ModifiedEvents >= 1 && st.DeletedEvents >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Retriever.Run returned error: %v", err)
	}

	finalStats := retriever.Stats()
	if finalStats.AddedEvents < 1 || finalStats.ModifiedEvents < 1 || finalStats.DeletedEvents < 1 {
		t.Fatalf("expected ADDED, MODIFIED, DELETED watch events, got %+v", finalStats)
	}

	var sawSnapshot, sawAdded, sawModified, sawDeleted bool
	for _, evt := range sink.getEvents() {
		switch evt.EventType {
		case models.ResourceEventSnapshot:
			sawSnapshot = true
		case models.ResourceEventAdded:
			if evt.Kind == "Deployment" && evt.Name == "watch-test" {
				sawAdded = true
			}
		case models.ResourceEventModified:
			if evt.Kind == "Deployment" && evt.Name == "watch-test" {
				sawModified = true
			}
		case models.ResourceEventDeleted:
			if evt.Kind == "Deployment" && evt.Name == "watch-test" {
				sawDeleted = true
			}
		}
	}
	if !sawSnapshot || !sawAdded || !sawModified || !sawDeleted {
		t.Fatalf("missing lifecycle events: snapshot=%v added=%v modified=%v deleted=%v",
			sawSnapshot, sawAdded, sawModified, sawDeleted)
	}
}

func TestRetrieverHandlesEmptyNetworkPolicyListsAndPhase1ConfigFixtures(t *testing.T) {
	dynClient := newFakeDynamicClient()
	disco := &fakediscovery.FakeDiscovery{
		Fake: &k8stesting.Fake{Resources: coreDiscoveryLists(true)},
	}
	sink := &captureSink{}
	retriever, err := NewRetriever(Options{ClusterID: "security-lab"}, dynClient, disco, sink)
	if err != nil {
		t.Fatalf("NewRetriever: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- retriever.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !retriever.Stats().Synced {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Retriever.Run: %v", err)
	}

	snap, ok := sink.latestSnapshot()
	if !ok || !snap.Synced {
		t.Fatalf("expected synced empty snapshot")
	}
	if snap.ResourceCounts["networking.k8s.io/v1/networkpolicies"] != 0 {
		t.Errorf("expected 0 networkpolicies, got %d", snap.ResourceCounts["networking.k8s.io/v1/networkpolicies"])
	}

	// Verify Phase 1 configs.json fixture objects sanitize cleanly.
	fixturePath := filepath.Join("..", "..", "..", "data", "samples", "configs.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Skipf("Phase 1 fixture %s not present: %v", fixturePath, err)
	}
	var wrapper struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		t.Fatalf("unmarshal Phase 1 configs fixture: %v", err)
	}
	for _, item := range wrapper.Items {
		u := &unstructured.Unstructured{Object: item}
		if _, err := SanitizeObject(u); err != nil {
			t.Fatalf("Phase 1 fixture object %s/%s failed sanitize: %v", u.GetKind(), u.GetName(), err)
		}
	}
}
