package identity

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/kube-hardening/collector/internal/normalization"
)

type fakeLookupStore struct {
	resources    map[string]*ResourceRecord // uid -> record
	ipHistory    []fakeIPInterval
	workloads    map[string]int64
	nextWorkload int64
}

type fakeIPInterval struct {
	match     PodIPMatch
	firstSeen time.Time
	deletedAt *time.Time
}

func newFakeLookupStore() *fakeLookupStore {
	return &fakeLookupStore{
		resources:    make(map[string]*ResourceRecord),
		workloads:    make(map[string]int64),
		nextWorkload: 1,
	}
}

func (f *fakeLookupStore) addResource(r *ResourceRecord) {
	f.resources[r.UID] = r
}

func (f *fakeLookupStore) FindPodByName(_ context.Context, _, namespace, podName string, _ time.Time) (*ResourceRecord, error) {
	for _, r := range f.resources {
		if r.Kind == "Pod" && r.Namespace == namespace && r.Name == podName {
			return r, nil
		}
	}
	return nil, nil
}

func (f *fakeLookupStore) FindResourceByUID(_ context.Context, _, uid string) (*ResourceRecord, error) {
	return f.resources[uid], nil
}

func (f *fakeLookupStore) FindControllerByName(_ context.Context, _, namespace, kind, name string) (*ResourceRecord, error) {
	for _, r := range f.resources {
		if r.Kind == kind && r.Namespace == namespace && r.Name == name {
			return r, nil
		}
	}
	return nil, nil
}

func (f *fakeLookupStore) FindPodsByIPAtTime(_ context.Context, _, podIP string, observedAt time.Time) ([]PodIPMatch, error) {
	var out []PodIPMatch
	for _, iv := range f.ipHistory {
		if iv.match.PodIP != podIP {
			continue
		}
		if observedAt.Before(iv.firstSeen.Add(-30 * time.Second)) {
			continue
		}
		if iv.deletedAt != nil && observedAt.After(iv.deletedAt.Add(30*time.Second)) {
			continue
		}
		out = append(out, iv.match)
	}
	return out, nil
}

func (f *fakeLookupStore) UpsertWorkload(_ context.Context, clusterID, namespace, kind, name, controllerUID string, _ map[string]string, _ time.Time, _ *time.Time) (int64, error) {
	key := fmt.Sprintf("%s|%s|%s|%s|%s", clusterID, namespace, kind, name, controllerUID)
	if id, ok := f.workloads[key]; ok {
		return id, nil
	}
	id := f.nextWorkload
	f.nextWorkload++
	f.workloads[key] = id
	return id, nil
}

func boolPtr(b bool) *bool { return &b }

func TestResolverReplicaSetToDeploymentAndPodRestartStability(t *testing.T) {
	store := newFakeLookupStore()
	now := time.Now().UTC()

	// Deployment -> ReplicaSet -> two pods (original + restarted replacement)
	store.addResource(&ResourceRecord{UID: "dep-frontend", Kind: "Deployment", Namespace: "boutique", Name: "frontend"})
	store.addResource(&ResourceRecord{
		UID: "rs-frontend-1", Kind: "ReplicaSet", Namespace: "boutique", Name: "frontend-6bffd66665",
		OwnerReferences: []OwnerRef{{Kind: "Deployment", Name: "frontend", UID: "dep-frontend", Controller: boolPtr(true)}},
	})
	store.addResource(&ResourceRecord{
		UID: "pod-frontend-old", Kind: "Pod", Namespace: "boutique", Name: "frontend-6bffd66665-old",
		OwnerReferences: []OwnerRef{{Kind: "ReplicaSet", Name: "frontend-6bffd66665", UID: "rs-frontend-1", Controller: boolPtr(true)}},
	})
	store.addResource(&ResourceRecord{
		UID: "pod-frontend-new", Kind: "Pod", Namespace: "boutique", Name: "frontend-6bffd66665-new",
		OwnerReferences: []OwnerRef{{Kind: "ReplicaSet", Name: "frontend-6bffd66665", UID: "rs-frontend-1", Controller: boolPtr(true)}},
	})

	resolver := NewResolver(store)
	ctx := context.Background()

	f1 := normalization.NormalizedFlow{
		ClusterID: "security-lab", ObservedAt: now,
		Source:      normalization.EndpointInfo{Namespace: "boutique", PodName: "frontend-6bffd66665-old"},
		Destination: normalization.EndpointInfo{EndpointType: normalization.EndpointTypeExternalIP, IP: "1.1.1.1", EndpointKey: "ext-ip:1.1.1.1"},
	}
	f2 := normalization.NormalizedFlow{
		ClusterID: "security-lab", ObservedAt: now.Add(time.Minute),
		Source:      normalization.EndpointInfo{Namespace: "boutique", PodName: "frontend-6bffd66665-new"},
		Destination: normalization.EndpointInfo{EndpointType: normalization.EndpointTypeExternalIP, IP: "1.1.1.1", EndpointKey: "ext-ip:1.1.1.1"},
	}

	if err := resolver.ResolveFlow(ctx, &f1); err != nil {
		t.Fatalf("ResolveFlow f1: %v", err)
	}
	if err := resolver.ResolveFlow(ctx, &f2); err != nil {
		t.Fatalf("ResolveFlow f2: %v", err)
	}

	if f1.Source.WorkloadKind != "Deployment" || f1.Source.WorkloadName != "frontend" {
		t.Fatalf("expected Deployment/frontend, got %s/%s", f1.Source.WorkloadKind, f1.Source.WorkloadName)
	}
	if f1.Source.EndpointKey != f2.Source.EndpointKey || *f1.Source.WorkloadID != *f2.Source.WorkloadID {
		t.Fatalf("restarted pods should resolve to identical logical workload: f1=(%s,%d) f2=(%s,%d)",
			f1.Source.EndpointKey, *f1.Source.WorkloadID, f2.Source.EndpointKey, *f2.Source.WorkloadID)
	}
}

func TestResolverIPReuseNamespaceIsolationAndUnresolved(t *testing.T) {
	store := newFakeLookupStore()
	t1 := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)
	tDel := t1.Add(5 * time.Minute)
	t2 := t1.Add(10 * time.Minute)

	// Two identically named workloads in DIFFERENT namespaces, plus IP reuse across time.
	store.addResource(&ResourceRecord{UID: "dep-ns-a", Kind: "Deployment", Namespace: "ns-a", Name: "api"})
	store.addResource(&ResourceRecord{
		UID: "pod-a", Kind: "Pod", Namespace: "ns-a", Name: "api-1",
		OwnerReferences: []OwnerRef{{Kind: "Deployment", Name: "api", UID: "dep-ns-a", Controller: boolPtr(true)}},
	})
	store.addResource(&ResourceRecord{UID: "dep-ns-b", Kind: "Deployment", Namespace: "ns-b", Name: "api"})
	store.addResource(&ResourceRecord{
		UID: "pod-b", Kind: "Pod", Namespace: "ns-b", Name: "api-1",
		OwnerReferences: []OwnerRef{{Kind: "Deployment", Name: "api", UID: "dep-ns-b", Controller: boolPtr(true)}},
	})
	// CronJob -> Job -> Pod
	store.addResource(&ResourceRecord{UID: "cj-backup", Kind: "CronJob", Namespace: "ops", Name: "nightly"})
	store.addResource(&ResourceRecord{
		UID: "job-1", Kind: "Job", Namespace: "ops", Name: "nightly-123",
		OwnerReferences: []OwnerRef{{Kind: "CronJob", Name: "nightly", UID: "cj-backup", Controller: boolPtr(true)}},
	})
	store.addResource(&ResourceRecord{
		UID: "pod-job-1", Kind: "Pod", Namespace: "ops", Name: "nightly-123-abc",
		OwnerReferences: []OwnerRef{{Kind: "Job", Name: "nightly-123", UID: "job-1", Controller: boolPtr(true)}},
	})

	store.ipHistory = []fakeIPInterval{
		{match: PodIPMatch{PodUID: "pod-a", Namespace: "ns-a", PodName: "api-1", PodIP: "10.244.1.50"}, firstSeen: t1, deletedAt: &tDel},
		{match: PodIPMatch{PodUID: "pod-b", Namespace: "ns-b", PodName: "api-1", PodIP: "10.244.1.50"}, firstSeen: t2, deletedAt: nil},
	}

	resolver := NewResolver(store)
	ctx := context.Background()

	// Flow at t1 using only IP 10.244.1.50 should resolve to ns-a/Deployment/api.
	flowAtT1 := normalization.NormalizedFlow{
		ClusterID: "security-lab", ObservedAt: t1.Add(time.Minute),
		Source:      normalization.EndpointInfo{IP: "10.244.1.50"},
		Destination: normalization.EndpointInfo{Namespace: "ops", PodName: "nightly-123-abc"},
	}
	if err := resolver.ResolveFlow(ctx, &flowAtT1); err != nil {
		t.Fatalf("ResolveFlow t1: %v", err)
	}
	if flowAtT1.Source.EndpointKey != "k8s:ns-a/Deployment/api" {
		t.Errorf("expected ns-a/Deployment/api at t1, got %s", flowAtT1.Source.EndpointKey)
	}
	if flowAtT1.Destination.WorkloadKind != "CronJob" || flowAtT1.Destination.WorkloadName != "nightly" {
		t.Errorf("expected CronJob/nightly via Job->CronJob chain, got %s/%s", flowAtT1.Destination.WorkloadKind, flowAtT1.Destination.WorkloadName)
	}

	// Flow at t2 using the same reused IP 10.244.1.50 should resolve to ns-b/Deployment/api.
	flowAtT2 := normalization.NormalizedFlow{
		ClusterID: "security-lab", ObservedAt: t2.Add(time.Minute),
		Source:      normalization.EndpointInfo{IP: "10.244.1.50"},
		Destination: normalization.EndpointInfo{IP: "10.244.9.99"}, // unknown / not yet synced
	}
	if err := resolver.ResolveFlow(ctx, &flowAtT2); err != nil {
		t.Fatalf("ResolveFlow t2: %v", err)
	}
	if flowAtT2.Source.EndpointKey != "k8s:ns-b/Deployment/api" {
		t.Errorf("expected ns-b/Deployment/api at t2 after IP reuse, got %s", flowAtT2.Source.EndpointKey)
	}
	if *flowAtT1.Source.WorkloadID == *flowAtT2.Source.WorkloadID {
		t.Errorf("identically named workloads in different namespaces must have distinct workload IDs")
	}
	if flowAtT2.Destination.IdentityStatus != normalization.IdentityStatusUnresolved {
		t.Errorf("expected unresolved status for unknown IP, got %s", flowAtT2.Destination.IdentityStatus)
	}
}
