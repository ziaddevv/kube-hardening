package policyanalysis

import (
	"context"
	"testing"
	"time"
)

func sampleBoutiqueLikeSnapshot() ClusterSnapshot {
	return ClusterSnapshot{
		ClusterID:  "security-lab",
		CapturedAt: time.Now().UTC(),
		Namespaces: []NamespaceSpec{
			{Name: "argus-policy-test", Labels: map[string]string{"kubernetes.io/metadata.name": "argus-policy-test"}},
			{Name: "kube-system", Labels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
		},
		Workloads: []WorkloadSpec{
			{
				ID: "wl:1", ClusterID: "security-lab", Namespace: "argus-policy-test", Kind: "Deployment", Name: "web",
				ResourceVersion: "101", Labels: map[string]string{"app": "web"}, Active: true,
				Ports: []ContainerPortSpec{{Name: "http", ContainerPort: 8080, Protocol: "TCP"}},
			},
			{
				ID: "wl:2", ClusterID: "security-lab", Namespace: "argus-policy-test", Kind: "Deployment", Name: "api",
				ResourceVersion: "102", Labels: map[string]string{"app": "api"}, Active: true,
				Ports: []ContainerPortSpec{{Name: "api", ContainerPort: 9000, Protocol: "TCP"}},
			},
			{
				ID: "wl:3", ClusterID: "security-lab", Namespace: "argus-policy-test", Kind: "Deployment", Name: "db",
				ResourceVersion: "103", Labels: map[string]string{"app": "db"}, Active: true,
				Ports: []ContainerPortSpec{{Name: "pg", ContainerPort: 5432, Protocol: "TCP"}},
			},
			{
				ID: "wl:4", ClusterID: "security-lab", Namespace: "argus-policy-test", Kind: "Deployment", Name: "rogue-client",
				ResourceVersion: "104", Labels: map[string]string{"app": "rogue-client"}, Active: true,
			},
			{
				ID: "wl:5", ClusterID: "security-lab", Namespace: "kube-system", Kind: "Deployment", Name: "coredns",
				ResourceVersion: "105", Labels: map[string]string{"k8s-app": "kube-dns"}, Active: true,
				Ports: []ContainerPortSpec{{Name: "dns", ContainerPort: 53, Protocol: "UDP"}, {Name: "dns-tcp", ContainerPort: 53, Protocol: "TCP"}},
			},
		},
		ObservedDependencies: []ObservedDependency{
			{SourceNamespace: "argus-policy-test", SourceWorkload: "web", SourceEndpoint: "k8s:argus-policy-test/Deployment/web", DestNamespace: "argus-policy-test", DestWorkload: "api", DestEndpoint: "k8s:argus-policy-test/Deployment/api", Protocol: "TCP", Port: 9000},
			{SourceNamespace: "argus-policy-test", SourceWorkload: "api", SourceEndpoint: "k8s:argus-policy-test/Deployment/api", DestNamespace: "argus-policy-test", DestWorkload: "db", DestEndpoint: "k8s:argus-policy-test/Deployment/db", Protocol: "TCP", Port: 5432},
		},
		RequiredDependencies: []ObservedDependency{
			{SourceNamespace: "argus-policy-test", SourceWorkload: "api", SourceEndpoint: "k8s:argus-policy-test/Deployment/api", DestNamespace: "argus-policy-test", DestWorkload: "db", DestEndpoint: "k8s:argus-policy-test/Deployment/db", Protocol: "TCP", Port: 5432, Required: true, Description: "api must reach db"},
		},
	}
}

func TestAnalyzer_NPGuardPolicyCreationAndBeforeAfterDiff(t *testing.T) {
	analyzer := NewAnalyzer("")
	if !analyzer.NPGuard.Available() {
		t.Log("NP-Guard netpolicy binary not found; running native fallback")
	}
	snap := sampleBoutiqueLikeSnapshot()

	proposedYAML := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-least-privilege
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: web
    ports:
    - protocol: TCP
      port: 9000
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: db
    ports:
    - protocol: TCP
      port: 5432
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
`
	res, err := analyzer.Analyze(context.Background(), snap, ProposedChange{
		Operation:          OpCreate,
		TargetWorkloadID:   "wl:2",
		TargetNamespace:    "argus-policy-test",
		TargetWorkloadName: "api",
		Policy: PolicyObject{
			APIVersion: "networking.k8s.io/v1",
			Kind:       "NetworkPolicy",
			Namespace:  "argus-policy-test",
			Name:       "api-least-privilege",
			RawYAML:    proposedYAML,
		},
	})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if res.SemanticAnalysis.TargetIsolatedIngressBefore || res.SemanticAnalysis.TargetIsolatedEgressBefore {
		t.Fatalf("expected target not isolated before")
	}
	if !res.SemanticAnalysis.TargetIsolatedIngressAfter || !res.SemanticAnalysis.TargetIsolatedEgressAfter {
		t.Fatalf("expected target isolated ingress & egress after")
	}
	if len(res.NewlyDenied) == 0 {
		t.Fatalf("expected newly denied connections when isolating api, got 0")
	}
	if len(res.RequiredDependenciesAtRisk) != 0 {
		t.Fatalf("expected 0 required dependencies at risk, got %+v", res.RequiredDependenciesAtRisk)
	}
}

func TestAnalyzer_AdditiveOverlappingPoliciesDetected(t *testing.T) {
	analyzer := NewAnalyzer("")
	snap := sampleBoutiqueLikeSnapshot()
	// Existing overly permissive policy allows ALL ingress to app=api
	snap.Policies = []PolicyObject{
		{
			APIVersion: "networking.k8s.io/v1",
			Kind:       "NetworkPolicy",
			Namespace:  "argus-policy-test",
			Name:       "legacy-allow-all-api",
			RawYAML: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: legacy-allow-all-api
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  ingress:
  - {}
`,
		},
	}

	// Proposed restrictive policy tries to restrict api to web only (additive create, NOT replacing legacy!)
	res, err := analyzer.Analyze(context.Background(), snap, ProposedChange{
		Operation:          OpCreate,
		TargetWorkloadID:   "wl:2",
		TargetNamespace:    "argus-policy-test",
		TargetWorkloadName: "api",
		Policy: PolicyObject{
			APIVersion: "networking.k8s.io/v1",
			Kind:       "NetworkPolicy",
			Namespace:  "argus-policy-test",
			Name:       "api-strict-web-only",
			RawYAML: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-strict-web-only
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: web
    ports:
    - protocol: TCP
      port: 9000
`,
		},
	})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if !res.SemanticAnalysis.AdditiveOverlapDetected {
		t.Fatalf("expected AdditiveOverlapDetected=true for overlapping policies")
	}
	if len(res.SemanticAnalysis.ExcessivePermissionsRemain) == 0 {
		t.Fatalf("expected ExcessivePermissionsRemain to flag legacy-allow-all-api keeping All Connections open")
	}

	// Verify native evaluator confirms rogue-client -> api TCP/9000 is STILL ALLOWED because of union semantics!
	afterPols := ApplyProposedChange(snap.Policies, ProposedChange{
		Operation: OpCreate,
		Policy: PolicyObject{
			Kind: "NetworkPolicy", Namespace: "argus-policy-test", Name: "api-strict-web-only",
			RawYAML: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-strict-web-only
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: web
    ports:
    - protocol: TCP
      port: 9000
`,
		},
	})
	k8sPols, _ := ParseK8sNetworkPolicies(afterPols)
	allowed, _, _ := EvalWorkloadToWorkload(snap.Workloads[3], snap.Workloads[1], "TCP", 9000, k8sPols, BuildNamespaceLabelMap(snap.Namespaces))
	if !allowed {
		t.Fatalf("expected rogue-client -> api to remain ALLOWED under additive union semantics")
	}
}

func TestAnalyzer_RequiredDependencyBreakageAndUnsupportedCilium(t *testing.T) {
	analyzer := NewAnalyzer("")
	snap := sampleBoutiqueLikeSnapshot()

	// Policy isolates api egress to DNS only (accidentally blocking required api -> db TCP/5432!)
	res, err := analyzer.Analyze(context.Background(), snap, ProposedChange{
		Operation:          OpCreate,
		TargetWorkloadID:   "wl:2",
		TargetNamespace:    "argus-policy-test",
		TargetWorkloadName: "api",
		Policy: PolicyObject{
			APIVersion: "networking.k8s.io/v1",
			Kind:       "NetworkPolicy",
			Namespace:  "argus-policy-test",
			Name:       "api-breaks-db",
			RawYAML: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-breaks-db
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Egress]
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
`,
		},
	})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if len(res.RequiredDependenciesAtRisk) != 1 || res.RequiredDependenciesAtRisk[0].Port != 5432 {
		t.Fatalf("expected required dependency api->db:5432 flagged at risk, got %+v", res.RequiredDependenciesAtRisk)
	}

	// Now add a CiliumNetworkPolicy with egressDeny & toFQDNs and verify unsupported_semantics is flagged!
	snap.Policies = append(snap.Policies, PolicyObject{
		APIVersion: "cilium.io/v2",
		Kind:       "CiliumNetworkPolicy",
		Namespace:  "argus-policy-test",
		Name:       "cilium-deny-ext",
		RawYAML: `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: cilium-deny-ext
  namespace: argus-policy-test
spec:
  endpointSelector:
    matchLabels:
      app: api
  egressDeny:
  - toCIDR: ["1.1.1.1/32"]
  egress:
  - toFQDNs:
    - matchName: "api.example.com"
`,
	})
	cilRes := InspectCiliumPolicies(snap.Workloads[1], snap.Policies, nil)
	if len(cilRes.Unsupported) < 2 || len(cilRes.DenyConflicts) != 1 {
		t.Fatalf("expected Cilium deny conflict & toFQDNs unsupported semantics, got unsupported=%+v deny=%+v", cilRes.Unsupported, cilRes.DenyConflicts)
	}
}
